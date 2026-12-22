"""Azure Well-Architected dashboard: profile, ranked recommendations, remediation, and chat.

Reads and writes the same store as the hosted agent (Cosmos DB in Azure, local files for development),
runs scans with its own read-only identity, and calls the hosted agent for remediation and chat.
"""

from __future__ import annotations

import asyncio
import logging
import os
import sys
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ValidationError
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.routing import Route

from waf.access import check_access, check_management_group, scope_report
from waf.applications import build_index, discover
from waf.arm import ArmClient
from waf.config import scan_scope, scope_management_groups
from waf.iac import (
    BASELINES,
    MAX_UPLOAD_BYTES,
    TERRAFORM_BASELINES,
    IacError,
    IacReview,
    analyze,
    analyzer_available,
    analyzer_status,
    check_baseline,
    detect_language,
    extract_files,
    new_review_id,
    normalize_files,
    review_summary,
    validate_references,
)
from waf.lenses import get_lens, list_lenses
from waf.models import ScanResult
from waf.prioritize import application_report, architecture_insights, build_groups, rank_recommendations, score_group
from waf.profile import Profile, ScanScope
from waf.scanner import run_scan
from waf.store import Store, create_store
from waf.summary import build_summary, compact
from waf.themes import theme_for
from waf.topology import topology_view
from waf.tracking import Status, TrackingRecord, set_status, status_of, summarize as tracking_summary, visible_findings

from agent_client import AgentClient, AgentError
from mcp_server import MCP_PATH, METADATA_PATHS, EntraTokenValidator, McpEndpoint, build_server, protected_resource_metadata
from render import IAC_SECTION_KEYS, split_sections, to_html

logger = logging.getLogger("dashboard")
STATIC = Path(__file__).resolve().parent / "static"
CLIENT_HEADER = "x-waf-client"
REMEDIATION_PROMPT = """\
Generate remediation for finding {finding_id}. First call get_remediation_context for it, then verify syntax
with the Microsoft Learn tools. Cover all {affected} affected resources where practical.
Answer with exactly these level-2 sections, in this order, and nothing before the first one:
## Azure portal
## Azure CLI
## Bicep
## Notes
Put prerequisites, trade-offs against the user's goals, effort, and how to verify the fix under Notes."""
IAC_REVIEW_PROMPT = """\
Write an architecture review of IaC review {review_id}. Call get_iac_review first, then get_iac_source for
each file you cite. Answer with exactly these level-2 sections, in this order, and nothing before the first one:
## Summary
## Top risks
## Recommended changes
## Trade-offs and gaps
Under Summary, describe the architecture the files deploy and the overall posture by pillar against the
user's goals. Under Top risks, rank the five most important issues, citing rule or check IDs, resources, and
files with line numbers. Under Recommended changes, show minimal edits to the uploaded files in their own
language (Bicep or Terraform) for those risks, each with its file path. Under Trade-offs and gaps, cover
cross-pillar trade-offs, placeholder parameters or unset variables, and what the rule engine (PSRule for
Bicep and ARM, Trivy for Terraform) can't check (for example traffic, data, and application code)."""
SAMPLE_DIR = Path(__file__).resolve().parent / "samples" / "contoso-web"


class State:
    def __init__(self) -> None:
        self.store: Store | None = None
        self.agent: AgentClient | None = None
        self.credential: Any = None
        self.latest: ScanResult | None = None
        self.scan_task: asyncio.Task | None = None
        self.scan_status: dict[str, Any] = {"running": False}
        self.remediation_tasks: dict[str, asyncio.Task] = {}
        self.remediation_errors: dict[str, str] = {}
        self.iac_tasks: dict[str, asyncio.Task] = {}
        self.iac_status: dict[str, dict[str, Any]] = {}
        self.iac_slots = asyncio.Semaphore(1)
        self.mcp: Any = None


state = State()


def _credential() -> Any:
    if state.credential is None:
        from azure.identity import DefaultAzureCredential

        state.credential = DefaultAzureCredential()
    return state.credential


@asynccontextmanager
async def lifespan(_: FastAPI):
    state.store = create_store(_credential() if os.environ.get("WAF_COSMOS_ENDPOINT") else None)
    if endpoint := os.environ.get("WAF_AGENT_ENDPOINT"):
        state.agent = AgentClient(endpoint, _credential())
    # The MCP session manager runs once per server instance, so each app start gets a new one.
    state.mcp = build_server(sys.modules[__name__])
    state.mcp.streamable_http_app()
    async with state.mcp.session_manager.run():
        yield
    state.mcp = None
    await state.store.aclose()
    if state.agent:
        await state.agent.aclose()


class SecurityMiddleware(BaseHTTPMiddleware):
    """Require the Container Apps sign-in when configured, and a custom header on state-changing calls.

    Browsers can't add custom headers to cross-site requests without a CORS preflight, which this app
    never grants, so the header blocks cross-site request forgery.
    """

    async def dispatch(self, request: Request, call_next):
        # /mcp checks bearer tokens itself (no cookies, so no cross-site risk); its metadata is public.
        if request.url.path in ("/healthz", MCP_PATH, *METADATA_PATHS):
            return await call_next(request)
        if os.environ.get("WAF_REQUIRE_AUTH", "").lower() == "true" and not request.headers.get("x-ms-client-principal-id"):
            return JSONResponse({"detail": "Sign-in required."}, status_code=401)
        if request.method not in ("GET", "HEAD", "OPTIONS") and request.headers.get(CLIENT_HEADER) != "dashboard":
            return JSONResponse({"detail": "Missing client header."}, status_code=403)
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("Cache-Control", "no-cache")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'",
        )
        return response


app = FastAPI(title="Azure Well-Architected Agent", lifespan=lifespan)
app.add_middleware(SecurityMiddleware)
app.add_middleware(GZipMiddleware, minimum_size=1024)


async def latest_scan() -> ScanResult | None:
    scan_id = await state.store.latest_scan_id()
    if scan_id is None:
        return None
    if state.latest is None or state.latest.scan_id != scan_id:
        state.latest = await state.store.load_scan(scan_id)
    return state.latest


async def require_scan() -> ScanResult:
    scan = await latest_scan()
    if scan is None:
        raise HTTPException(404, "No scan yet. Run a scan first.")
    return scan


async def visible_scan(include_suppressed: bool = False) -> tuple[ScanResult, dict[str, TrackingRecord]]:
    """The latest scan without accepted-risk and dismissed findings, and the tracking records."""
    scan = await require_scan()
    tracking = await state.store.load_tracking()
    return visible_findings(scan, tracking, include_suppressed), tracking


def principals() -> dict[str, str]:
    return {"dashboard": os.environ.get("WAF_DASHBOARD_PRINCIPAL_ID", ""), "agent": os.environ.get("WAF_AGENT_PRINCIPAL_ID", "")}


def require_agent() -> AgentClient:
    if state.agent is None:
        raise HTTPException(503, "The agent endpoint isn't configured (WAF_AGENT_ENDPOINT).")
    return state.agent


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/me")
async def me(request: Request) -> dict[str, Any]:
    iac_available, iac_reason = analyzer_available()
    return {
        "name": request.headers.get("x-ms-client-principal-name") or "local developer",
        "agent_configured": state.agent is not None,
        "storage": "Cosmos DB" if os.environ.get("WAF_COSMOS_ENDPOINT") else "local files",
        "iac_available": iac_available,
        "iac_unavailable_reason": iac_reason or None,
    }


@app.get("/api/summary")
async def summary() -> dict[str, Any]:
    scan = await latest_scan()
    history = await state.store.list_scans(limit=30)
    result: dict[str, Any] = {"scan_status": state.scan_status, "history": history}
    if scan is not None:
        profile = await state.store.load_profile()
        tracking = await state.store.load_tracking()
        result["summary"] = build_summary(visible_findings(scan, tracking), top_n=5, profile=profile)
        result["summary"]["completed_at"] = scan.completed_at.isoformat()
        result["summary"]["regions"] = scan.regions
        result["tracking"] = tracking_summary(tracking, scan)
    return result


@app.get("/api/recommendations")
async def recommendations(
    pillar: str | None = None, application: str | None = None, theme: str | None = None, quick_wins: bool = False,
    include_suppressed: bool = False, lens: str | None = None,
) -> dict[str, Any]:
    try:
        workload_lens = get_lens(lens)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    scan, tracking = await visible_scan(include_suppressed)
    profile = await state.store.load_profile()
    items = rank_recommendations(scan, profile, pillar=pillar or None, application=application or None,
                                 theme=theme or None, quick_wins_only=quick_wins, tracking=tracking, lens=workload_lens)
    hidden = len((await require_scan()).findings) - len(scan.findings)
    return {"items": items, "scan_id": scan.scan_id, "hidden_findings": hidden,
            "lens": workload_lens.describe() if workload_lens else None}


@app.get("/api/lenses")
async def lenses() -> list[dict[str, Any]]:
    return list_lenses()


@app.get("/api/recommendations/detail")
async def recommendation_detail(source: str, rule_id: str) -> dict[str, Any]:
    scan = await require_scan()
    profile = await state.store.load_profile()
    index = build_index(scan, profile)
    group = next((g for g in build_groups(scan, index) if g.key == (source, rule_id)), None)
    if group is None:
        raise HTTPException(404, "Recommendation not found in the latest scan.")
    tracking = await state.store.load_tracking()
    item = score_group(group, scan, profile, tracking) or {}
    first = group.findings[0]
    findings = [
        {**compact(f), "applications": [a.name for a in index.apps_for(f.resource_id, f.resource_group)],
         "monthly_cost": f.monthly_cost, "resource_id": f.resource_id, "location": f.location,
         "status": status_of(tracking, f.id).value,
         "tracking": tracking[f.id].model_dump(mode="json") if f.id in tracking else None}
        for f in group.findings
    ]
    return {
        **item,
        "description": first.description,
        "guidance": first.recommendation,
        "learn_more_url": first.learn_more_url,
        "findings": findings,
    }


@app.get("/api/findings/{finding_id}")
async def finding_detail(finding_id: str) -> dict[str, Any]:
    scan = await require_scan()
    finding = next((f for f in scan.findings if f.id.lower() == finding_id.lower()), None)
    if finding is None:
        raise HTTPException(404, "Finding not found in the latest scan.")
    record = (await state.store.load_tracking()).get(finding.id)
    return {**finding.model_dump(mode="json", exclude_none=True), "theme": theme_for(finding).name,
            "tracking": record.model_dump(mode="json") if record else {"status": "Open"}}


@app.get("/api/applications")
async def applications() -> dict[str, Any]:
    scan, _ = await visible_scan()
    return application_report(scan, await state.store.load_profile())


@app.get("/api/architecture")
async def architecture() -> list[dict[str, Any]]:
    scan, _ = await visible_scan()
    return architecture_insights(scan, await state.store.load_profile())


@app.get("/api/topology")
async def topology(application: str | None = None, network: bool = True, detail: bool = True) -> dict[str, Any]:
    scan, tracking = await visible_scan()
    try:
        return topology_view(scan, await state.store.load_profile(), application or None, include_network=network,
                             detail=detail, tracking=tracking)
    except KeyError:
        raise HTTPException(404, f"No application named {application!r}.") from None


@app.get("/api/profile")
async def get_profile() -> dict[str, Any]:
    profile = await state.store.load_profile()
    scan = await latest_scan()
    return {
        "profile": profile.model_dump(mode="json"),
        "resource_groups": sorted(scan.resource_groups) if scan else [],
        "resource_types": sorted(scan.resource_types) if scan else [],
        "regions": sorted(scan.region_counts) if scan else [],
        "subscriptions": scan.subscription_ids if scan else [],
        "candidates": discover(scan, profile) if scan else None,
    }


@app.put("/api/profile")
async def put_profile(payload: dict[str, Any]) -> dict[str, Any]:
    if "scope" not in payload:
        # The goals form doesn't edit the scan scope; keep the saved one.
        payload = {**payload, "scope": (await state.store.load_profile()).scope.model_dump(mode="json")}
    try:
        profile = Profile.model_validate(payload).touch()
    except ValidationError as exc:
        raise HTTPException(422, exc.errors(include_url=False, include_context=False)) from exc
    names = [app.name.lower() for app in profile.applications]
    if len(names) != len(set(names)):
        raise HTTPException(422, "Application names must be unique.")
    await state.store.save_profile(profile)
    return {"profile": profile.model_dump(mode="json")}


async def _scan(subscriptions: list[str], regions: list[str], management_groups: list[str] | None = None) -> None:
    try:
        result = await run_scan(subscriptions, credential=_credential(), previous=await latest_scan(), regions=regions,
                                management_group_ids=management_groups)
        await state.store.save_scan_and_reconcile(result)
        state.latest = result
        state.scan_status = {"running": False, "scan_id": result.scan_id, "finished_at": result.completed_at.isoformat(),
                             "collectors": [s.model_dump(exclude_none=True) for s in result.collectors]}
    except Exception as exc:
        logger.exception("scan failed")
        state.scan_status = {"running": False, "error": str(exc)[:500]}


@app.post("/api/scan", status_code=202)
async def start_scan() -> dict[str, Any]:
    if state.scan_status.get("running"):
        return state.scan_status
    try:
        profile = await state.store.load_profile()
        subscriptions, regions = scan_scope(profile)
    except ValueError as exc:
        raise HTTPException(500, str(exc)) from exc
    management_groups = scope_management_groups(profile)
    if not subscriptions and not management_groups:
        raise HTTPException(400, "No subscriptions are selected. Choose them under Scan scope on Goals & apps, or set WAF_SUBSCRIPTION_IDS.")
    state.scan_status = {"running": True, "started_at": datetime.now(timezone.utc).isoformat(),
                         "subscriptions": len(subscriptions), "management_groups": management_groups, "regions": regions}
    state.scan_task = asyncio.create_task(_scan(subscriptions, regions, management_groups))
    return state.scan_status


# ---------- Scan scope: subscriptions and regions ----------


@app.get("/api/scope")
async def get_scope() -> dict[str, Any]:
    profile = await state.store.load_profile()
    try:
        effective, regions = scan_scope(profile)
    except ValueError as exc:
        raise HTTPException(500, str(exc)) from exc
    try:
        async with ArmClient(_credential()) as arm:
            report = await scope_report(arm, [s.lower() for s in effective], principals(), scope_management_groups(profile))
    except Exception as exc:
        logger.exception("scope check failed")
        raise HTTPException(502, f"Couldn't list subscriptions with the dashboard's identity: {str(exc)[:300]}") from exc
    scan = await latest_scan()
    return {
        **report,
        "using_default": not profile.scope.subscription_ids and not profile.scope.management_group_ids,
        "regions": regions,
        "available_regions": [{"region": r, "resources": n} for r, n in sorted((scan.region_counts if scan else {}).items(), key=lambda x: -x[1])],
        "principals": principals(),
    }


class SubscriptionCheck(BaseModel):
    subscription_id: str = Field(pattern=r"^[0-9a-fA-F-]{36}$")


class ManagementGroupCheck(BaseModel):
    management_group_id: str = Field(pattern=r"^[A-Za-z0-9\-_.()]{1,90}$")


@app.post("/api/scope/check-management-group")
async def check_management_group_scope(body: ManagementGroupCheck) -> dict[str, Any]:
    try:
        async with ArmClient(_credential()) as arm:
            return await check_management_group(arm, body.management_group_id, principals())
    except Exception as exc:
        logger.exception("management group check failed")
        raise HTTPException(502, f"Couldn't check the management group with the dashboard's identity: {str(exc)[:300]}") from exc


@app.post("/api/scope/check")
async def check_scope(body: SubscriptionCheck) -> dict[str, Any]:
    try:
        async with ArmClient(_credential()) as arm:
            return await check_access(arm, body.subscription_id.lower(), principals())
    except Exception as exc:
        logger.exception("access check failed")
        raise HTTPException(502, f"Couldn't check access with the dashboard's identity: {str(exc)[:300]}") from exc


@app.put("/api/scope")
async def put_scope(body: dict[str, Any]) -> dict[str, Any]:
    try:
        scope = ScanScope.model_validate(body)
    except ValidationError as exc:
        raise HTTPException(422, exc.errors(include_url=False, include_context=False)) from exc
    profile = (await state.store.load_profile()).model_copy(deep=True)
    profile.scope = scope
    await state.store.save_profile(profile.touch())
    return {"scope": scope.model_dump(mode="json")}


# ---------- Tracking: finding status ----------


class StatusChange(BaseModel):
    status: Status
    finding_ids: list[str] = Field(default_factory=list, max_length=2000)
    source: str | None = Field(default=None, max_length=100)
    rule_id: str | None = Field(default=None, max_length=300)
    note: str = Field(default="", max_length=500)
    review_by: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")


@app.get("/api/tracking")
async def list_tracking(status: str | None = None) -> dict[str, Any]:
    tracking = await state.store.load_tracking()
    records = sorted(tracking.values(), key=lambda r: r.updated_at, reverse=True)
    if status:
        records = [r for r in records if r.effective_status().value == status]
    return {
        **tracking_summary(tracking, await latest_scan()),
        "items": [{**r.model_dump(mode="json"), "effective_status": r.effective_status().value} for r in records[:500]],
    }


@app.put("/api/tracking")
async def put_tracking(body: StatusChange, request: Request) -> dict[str, Any]:
    scan = await require_scan()
    if body.finding_ids:
        wanted = {fid.lower() for fid in body.finding_ids}
        findings = [f for f in scan.findings if f.id.lower() in wanted]
    elif body.source and body.rule_id:
        findings = [f for f in scan.findings if f.source.value == body.source and (f.rule_id or f.title) == body.rule_id]
    else:
        raise HTTPException(422, "Provide finding_ids, or source and rule_id.")
    if not findings:
        raise HTTPException(404, "No matching findings in the latest scan.")
    tracking = await state.store.load_tracking()
    review_by = datetime.strptime(body.review_by, "%Y-%m-%d").date() if body.review_by else None
    who = request.headers.get("x-ms-client-principal-name") or "dashboard user"
    try:
        changed = set_status(tracking, findings, body.status, body.note, who, review_by)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    await state.store.save_tracking_records(changed)
    return {"updated": len(changed), "status": body.status.value}


@app.get("/api/scan/status")
async def scan_status() -> dict[str, Any]:
    return state.scan_status


def _remediation_view(record: dict[str, Any]) -> dict[str, Any]:
    sections = split_sections(record.get("markdown", ""))
    return {
        "status": "ready",
        "finding_id": record.get("finding_id"),
        "scan_id": record.get("scan_id"),
        "generated_at": record.get("generated_at"),
        "tabs": {key: to_html(value) for key, value in sections.items() if value},
    }


async def _generate_remediation(finding_id: str, affected: int, scan_id: str) -> None:
    try:
        text, _ = await require_agent().respond(REMEDIATION_PROMPT.format(finding_id=finding_id, affected=affected))
        if not text:
            raise AgentError("The agent returned an empty response.")
        await state.store.save_remediation(finding_id, {
            "finding_id": finding_id, "scan_id": scan_id, "markdown": text,
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        })
        state.remediation_errors.pop(finding_id, None)
    except Exception as exc:
        logger.exception("remediation failed for %s", finding_id)
        state.remediation_errors[finding_id] = str(exc)[:500]
    finally:
        state.remediation_tasks.pop(finding_id, None)


class RemediationRequest(BaseModel):
    refresh: bool = False


@app.post("/api/remediation/{finding_id}")
async def remediation(finding_id: str, body: RemediationRequest) -> dict[str, Any]:
    scan = await require_scan()
    finding = next((f for f in scan.findings if f.id.lower() == finding_id.lower()), None)
    if finding is None:
        raise HTTPException(404, "Finding not found in the latest scan.")
    require_agent()
    if finding.id in state.remediation_tasks:
        return {"status": "generating"}
    if not body.refresh and (record := await state.store.get_remediation(finding.id)):
        return _remediation_view(record)
    affected = sum(1 for f in scan.findings if f.source == finding.source and f.rule_id == finding.rule_id)
    state.remediation_errors.pop(finding.id, None)
    state.remediation_tasks[finding.id] = asyncio.create_task(_generate_remediation(finding.id, affected, scan.scan_id))
    return {"status": "generating"}


@app.get("/api/remediation/{finding_id}")
async def remediation_status(finding_id: str) -> dict[str, Any]:
    if finding_id in state.remediation_tasks:
        return {"status": "generating"}
    if error := state.remediation_errors.get(finding_id):
        return {"status": "error", "error": error}
    record = await state.store.get_remediation(finding_id)
    return _remediation_view(record) if record else {"status": "none"}


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=4000)
    conversation_id: str | None = Field(default=None, max_length=200)


@app.post("/api/chat")
async def chat(body: ChatRequest) -> dict[str, Any]:
    agent = require_agent()
    try:
        conversation = body.conversation_id or await agent.create_conversation()
        text, conversation = await agent.respond(body.message, conversation)
    except AgentError as exc:
        raise HTTPException(502, str(exc)) from exc
    return {"html": to_html(text), "conversation_id": conversation}


@app.get("/")
async def index() -> FileResponse:
    return FileResponse(STATIC / "index.html")


# ---------- Pre-deployment IaC review ----------


async def _run_iac_review(review_id: str, files: dict[str, str], name: str, baseline: str) -> None:
    try:
        async with state.iac_slots:
            review = await asyncio.to_thread(analyze, files, name, baseline, review_id)
        await state.store.save_iac_review(review)
        state.iac_status[review_id] = {"status": review.status, "error": review.error, "name": name}
    except Exception as exc:
        logger.exception("IaC review %s failed", review_id)
        state.iac_status[review_id] = {"status": "failed", "error": str(exc)[:500], "name": name}
    finally:
        state.iac_tasks.pop(review_id, None)


def _start_iac_review(files: dict[str, str], name: str, baseline: str) -> dict[str, Any]:
    try:
        language = detect_language(files)
        check_baseline(language, baseline)
    except IacError as exc:
        raise HTTPException(422, str(exc)) from exc
    available, reason = analyzer_available(language)
    if not available:
        raise HTTPException(503, reason)
    try:
        validate_references(files)
    except IacError as exc:
        raise HTTPException(422, str(exc)) from exc
    review_id = new_review_id()
    state.iac_status[review_id] = {"status": "running", "name": name, "baseline": baseline, "language": language,
                                   "created_at": datetime.now(timezone.utc).isoformat()}
    state.iac_tasks[review_id] = asyncio.create_task(_run_iac_review(review_id, files, name[:80], baseline))
    return {"review_id": review_id, "status": "running"}


@app.post("/api/iac/reviews", status_code=202)
async def upload_iac_review(request: Request, name: str = "upload", baseline: str = "Azure.Default") -> dict[str, Any]:
    if int(request.headers.get("content-length") or 0) > MAX_UPLOAD_BYTES:
        raise HTTPException(413, f"The upload is larger than {MAX_UPLOAD_BYTES // (1024 * 1024)} MB.")
    try:
        files = extract_files(await request.body(), name)
    except IacError as exc:
        raise HTTPException(422, str(exc)) from exc
    return _start_iac_review(files, Path(name).name or "upload", baseline)


class InlineReview(BaseModel):
    files: dict[str, str]
    name: str = Field(default="inline", max_length=80)
    baseline: str = "Azure.Default"


@app.post("/api/iac/reviews/inline", status_code=202)
async def inline_iac_review(body: InlineReview) -> dict[str, Any]:
    try:
        files = normalize_files(body.files)
    except IacError as exc:
        raise HTTPException(422, str(exc)) from exc
    return _start_iac_review(files, body.name, body.baseline)


TERRAFORM_SAMPLE_DIR = SAMPLE_DIR.parent / "contoso-tf"


@app.post("/api/iac/reviews/sample", status_code=202)
async def sample_iac_review(baseline: str = "Azure.Default", language: str = "bicep") -> dict[str, Any]:
    if language == "terraform":
        files = {p.relative_to(TERRAFORM_SAMPLE_DIR).as_posix(): p.read_text(encoding="utf-8")
                 for p in TERRAFORM_SAMPLE_DIR.rglob("*.tf")}
        return _start_iac_review(files, "contoso-tf (sample)", baseline)
    files = {p.relative_to(SAMPLE_DIR).as_posix(): p.read_text(encoding="utf-8") for p in SAMPLE_DIR.rglob("*.bicep")}
    return _start_iac_review(files, "contoso-web (sample)", baseline)


@app.get("/api/iac/reviews")
async def list_iac_reviews() -> dict[str, Any]:
    available, reason = analyzer_available()
    stored = await state.store.list_iac_reviews(limit=30)
    stored_ids = {entry["review_id"] for entry in stored}
    running = [{"review_id": review_id, **status} for review_id, status in state.iac_status.items()
               if status.get("status") == "running" and review_id not in stored_ids]
    return {"reviews": running + stored, "baselines": BASELINES, "terraform_baselines": TERRAFORM_BASELINES,
            "lenses": list_lenses(),
            "languages": analyzer_status(), "available": available, "unavailable_reason": reason or None}


async def _load_review(review_id: str) -> IacReview:
    try:
        review = await state.store.load_iac_review(review_id)
    except ValueError as exc:
        raise HTTPException(404, "Review not found.") from exc
    if review is None:
        raise HTTPException(404, "Review not found.")
    return review


@app.get("/api/iac/reviews/{review_id}/status")
async def iac_review_status(review_id: str) -> dict[str, Any]:
    if status := state.iac_status.get(review_id):
        return {"review_id": review_id, **status}
    review = await _load_review(review_id)
    return {"review_id": review_id, "status": review.status, "error": review.error}


@app.get("/api/iac/reviews/{review_id}")
async def iac_review_detail(review_id: str) -> dict[str, Any]:
    review = await _load_review(review_id)
    return review_summary(review, await state.store.load_profile())


@app.get("/api/iac/reviews/{review_id}/source")
async def iac_review_source(review_id: str, path: str) -> dict[str, Any]:
    review = await _load_review(review_id)
    if path not in review.sources:
        raise HTTPException(404, "File not found in the review.")
    return {"path": path, "text": review.sources[path]}


def _agent_review_key(review_id: str) -> str:
    return f"IAC-{review_id}"


def _agent_review_view(record: dict[str, Any]) -> dict[str, Any]:
    sections = split_sections(record.get("markdown", ""), IAC_SECTION_KEYS, default="summary")
    return {"status": "ready", "generated_at": record.get("generated_at"),
            "tabs": {key: to_html(value) for key, value in sections.items() if value}}


async def _generate_agent_review(review_id: str) -> None:
    key = _agent_review_key(review_id)
    try:
        text, _ = await require_agent().respond(IAC_REVIEW_PROMPT.format(review_id=review_id))
        if not text:
            raise AgentError("The agent returned an empty response.")
        await state.store.save_remediation(key, {"finding_id": key, "markdown": text,
                                                  "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds")})
        state.remediation_errors.pop(key, None)
    except Exception as exc:
        logger.exception("agent review failed for %s", review_id)
        state.remediation_errors[key] = str(exc)[:500]
    finally:
        state.remediation_tasks.pop(key, None)


@app.post("/api/iac/reviews/{review_id}/agent-review")
async def iac_agent_review(review_id: str, body: RemediationRequest) -> dict[str, Any]:
    review = await _load_review(review_id)
    if review.status != "completed":
        raise HTTPException(409, "The review didn't complete.")
    require_agent()
    key = _agent_review_key(review_id)
    if key in state.remediation_tasks:
        return {"status": "generating"}
    if not body.refresh and (record := await state.store.get_remediation(key)):
        return _agent_review_view(record)
    state.remediation_errors.pop(key, None)
    state.remediation_tasks[key] = asyncio.create_task(_generate_agent_review(review_id))
    return {"status": "generating"}


@app.get("/api/iac/reviews/{review_id}/agent-review")
async def iac_agent_review_status(review_id: str) -> dict[str, Any]:
    key = _agent_review_key(review_id)
    if key in state.remediation_tasks:
        return {"status": "generating"}
    if error := state.remediation_errors.get(key):
        return {"status": "error", "error": error}
    record = await state.store.get_remediation(key)
    return _agent_review_view(record) if record else {"status": "none"}


# ---------- Store API used by the hosted agent (Cosmos DB is private to this app's network) ----------


def require_store_principal(request: Request) -> None:
    """Only the configured principals (the hosted agent and the owner) may use the store API."""
    if os.environ.get("WAF_REQUIRE_AUTH", "").lower() != "true":
        return
    allowed = {p.strip().lower() for p in os.environ.get("WAF_STORE_PRINCIPALS", "").split(",") if p.strip()}
    if request.headers.get("x-ms-client-principal-id", "").lower() not in allowed:
        raise HTTPException(403, "This principal can't use the store API.")


def _json(body: str) -> Response:
    return Response(body, media_type="application/json")


@app.get("/api/store/tracking")
async def store_get_tracking(request: Request) -> dict[str, Any]:
    require_store_principal(request)
    return await state.store.list_tracking()


@app.put("/api/store/tracking")
async def store_put_tracking(request: Request) -> dict[str, Any]:
    require_store_principal(request)
    try:
        records = [TrackingRecord.model_validate(item) for item in await request.json()]
    except (ValidationError, ValueError, TypeError) as exc:
        raise HTTPException(422, "Invalid tracking records.") from exc
    await state.store.save_tracking_records(records)
    return {"saved": len(records)}


@app.get("/api/store/latest")
async def store_latest(request: Request) -> dict[str, Any]:
    require_store_principal(request)
    return {"scan_id": await state.store.latest_scan_id()}


@app.get("/api/store/scans")
async def store_list_scans(request: Request, limit: int = 30) -> list[dict[str, Any]]:
    require_store_principal(request)
    return await state.store.list_scans(limit=max(1, min(limit, 100)))


@app.get("/api/store/scans/{scan_id}")
async def store_get_scan(request: Request, scan_id: str) -> Response:
    require_store_principal(request)
    scan = state.latest if state.latest and state.latest.scan_id == scan_id else await state.store.load_scan(scan_id)
    if scan is None:
        raise HTTPException(404, "Scan not found.")
    return _json(scan.model_dump_json())


@app.post("/api/store/scans", status_code=201)
async def store_save_scan(request: Request) -> dict[str, Any]:
    require_store_principal(request)
    try:
        scan = ScanResult.model_validate_json(await request.body())
    except ValidationError as exc:
        raise HTTPException(422, "Invalid scan payload.") from exc
    await state.store.save_scan(scan)
    state.latest = scan
    return {"scan_id": scan.scan_id}


@app.get("/api/store/profile")
async def store_get_profile(request: Request) -> Response:
    require_store_principal(request)
    profile = await state.store.read_profile()
    if profile is None:
        raise HTTPException(404, "No profile saved yet.")
    return _json(profile.model_dump_json())


@app.put("/api/store/profile")
async def store_put_profile(request: Request) -> dict[str, Any]:
    require_store_principal(request)
    try:
        profile = Profile.model_validate_json(await request.body())
    except ValidationError as exc:
        raise HTTPException(422, "Invalid profile payload.") from exc
    await state.store.save_profile(profile)
    return {"saved": True}


@app.get("/api/store/remediation/{finding_id}")
async def store_get_remediation(request: Request, finding_id: str) -> dict[str, Any]:
    require_store_principal(request)
    record = await state.store.get_remediation(finding_id)
    if record is None:
        raise HTTPException(404, "No remediation saved for this finding.")
    return record


@app.put("/api/store/remediation/{finding_id}")
async def store_put_remediation(request: Request, finding_id: str, record: dict[str, Any]) -> dict[str, Any]:
    require_store_principal(request)
    await state.store.save_remediation(finding_id, record)
    return {"saved": True}


@app.get("/api/store/iac")
async def store_list_iac(request: Request, limit: int = 50) -> list[dict[str, Any]]:
    require_store_principal(request)
    return await state.store.list_iac_reviews(limit=max(1, min(limit, 100)))


@app.get("/api/store/iac/{review_id}")
async def store_get_iac(request: Request, review_id: str) -> Response:
    require_store_principal(request)
    return _json((await _load_review(review_id)).model_dump_json())


@app.post("/api/store/iac", status_code=201)
async def store_save_iac(request: Request) -> dict[str, Any]:
    require_store_principal(request)
    try:
        review = IacReview.model_validate_json(await request.body())
        await state.store.save_iac_review(review)
    except (ValidationError, ValueError) as exc:
        raise HTTPException(422, "Invalid review payload.") from exc
    return {"review_id": review.review_id}


app.mount("/static", StaticFiles(directory=STATIC), name="static")


# ---------- Remote MCP server for AI tools (see mcp_server.py) ----------


@app.get(METADATA_PATHS[0], include_in_schema=False)
@app.get(METADATA_PATHS[1], include_in_schema=False)
async def oauth_protected_resource(request: Request) -> JSONResponse:
    return protected_resource_metadata(request, EntraTokenValidator.from_env())


app.router.routes.append(Route(MCP_PATH, endpoint=McpEndpoint(lambda: state.mcp), methods=["GET", "POST", "DELETE"]))
