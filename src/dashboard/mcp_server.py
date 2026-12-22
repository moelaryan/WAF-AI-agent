"""Remote MCP server on the dashboard (/mcp): the Well-Architected data for AI tools such as GitHub Copilot.

Authentication follows the MCP authorization spec with Microsoft Entra ID: /mcp answers unauthenticated
requests with 401 and a pointer to protected resource metadata (RFC 9728), which names the tenant's Entra
authorization server and the dashboard API scope. VS Code then signs the user in with its built-in Microsoft
account provider. The app validates every bearer token itself (signature, issuer, audience, scope, client app,
and user), because Container Apps sign-in is turned off for these paths so it can't redirect them to a login page.

The tools read the same store as the dashboard and never change Azure. Two of them record data in the store:
run_scan (a new read-only scan) and set_finding_status (a decision on findings).
"""

from __future__ import annotations

import asyncio
import contextvars
import logging
import os
import time
from datetime import datetime, timezone
from typing import Annotated, Any, Literal

import jwt
from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from pydantic import Field

logger = logging.getLogger("dashboard.mcp")

MCP_PATH = "/mcp"
METADATA_PATHS = ("/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp")
SCOPE_NAME = "user_impersonation"
# Client apps whose tokens /mcp accepts: VS Code (GitHub Copilot) and Azure CLI (testing and scripts).
DEFAULT_CLIENT_APPS = ("aebc6443-996d-45c2-90f0-388ff96faa56", "04b07795-8ddb-461a-bbee-02f9e1bf7b46")
WAIT_REMEDIATION_S = 120
WAIT_IAC_S = 240
MAX_ITEMS = 50

current_user: contextvars.ContextVar[str] = contextvars.ContextVar("mcp_user", default="")

INSTRUCTIONS = """\
Azure Well-Architected Agent data for the user's Azure environment: scans of the selected subscriptions against the
five Well-Architected pillars (evidence from Azure Advisor, Microsoft Defender for Cloud, the Azure Proactive
Resiliency Library, custom rules, Azure Monitor utilization, and Cost Management), recommendations ranked in code
against the user's goal profile, application and architecture views, the application dependency topology, generated
remediation, pre-deployment IaC reviews (Bicep, ARM, Terraform), and finding status tracking.
Ground every statement about the environment in tool results and cite finding IDs (F-...). Don't invent findings,
scores, or savings; savings are estimates. Remediation is a proposal for the user; nothing here changes Azure.
Call set_finding_status only when the user explicitly asks to record a decision."""


# ---------- Authentication ----------


class AuthError(Exception):
    def __init__(self, status: int, error: str, description: str):
        super().__init__(description)
        self.status, self.error, self.description = status, error, description


def _csv(name: str, default: tuple[str, ...] = ()) -> set[str]:
    raw = os.environ.get(name)
    values = raw.split(",") if raw is not None else list(default)
    return {value.strip().lower() for value in values if value.strip()}


class EntraTokenValidator:
    """Validates v2 access tokens for the dashboard API's user_impersonation scope issued by the tenant."""

    def __init__(self, tenant_id: str, client_id: str, principals: set[str], client_apps: set[str], groups: set[str] | None = None):
        self.tenant_id, self.client_id = tenant_id, client_id
        self.principals, self.client_apps, self.groups = principals, client_apps, groups or set()
        self.issuer = f"https://login.microsoftonline.com/{tenant_id}/v2.0"
        self._keys = jwt.PyJWKClient(f"https://login.microsoftonline.com/{tenant_id}/discovery/v2.0/keys", cache_keys=True, lifespan=3600)

    @classmethod
    def from_env(cls) -> "EntraTokenValidator | None":
        tenant, client = os.environ.get("WAF_TENANT_ID", ""), os.environ.get("WAF_AUTH_CLIENT_ID", "")
        if not tenant or not client:
            return None
        return cls(tenant, client, _csv("WAF_MCP_PRINCIPALS"), _csv("WAF_MCP_CLIENT_APPS", DEFAULT_CLIENT_APPS), _csv("WAF_MCP_GROUPS"))

    @staticmethod
    def scope_for(resource: str) -> str:
        # The scope is advertised under the MCP URL (also an identifier URI of the app registration) because MCP
        # clients send that URL as the RFC 8707 resource, and Entra rejects a resource that doesn't match the
        # scope (AADSTS9010010). Tokens are the same either way: v2 tokens carry the client ID as audience.
        return f"{resource}/{SCOPE_NAME}"

    def _signing_key(self, token: str) -> Any:
        return self._keys.get_signing_key_from_jwt(token).key

    async def validate(self, token: str) -> dict[str, Any]:
        try:
            key = await asyncio.to_thread(self._signing_key, token)
            claims = jwt.decode(token, key, algorithms=["RS256"], audience=[self.client_id, f"api://{self.client_id}"],
                                issuer=self.issuer, options={"require": ["exp", "iat", "aud", "iss"]}, leeway=60)
        except jwt.PyJWTError as exc:
            raise AuthError(401, "invalid_token", f"The access token isn't valid: {exc}") from exc
        if SCOPE_NAME not in str(claims.get("scp", "")).split():
            raise AuthError(403, "insufficient_scope", f"The token needs the {SCOPE_NAME} scope.")
        client = str(claims.get("azp") or claims.get("appid") or "").lower()
        if self.client_apps and client not in self.client_apps:
            raise AuthError(403, "invalid_token", "This client application isn't allowed to use the MCP server.")
        user = str(claims.get("oid", "")).lower()
        if user and user in self.principals:
            return claims
        if self.groups:
            if "groups" in (claims.get("_claim_names") or {}):
                raise AuthError(403, "invalid_token", "You're in too many groups for the token to list them; ask the owner to add your user ID instead.")
            if self.groups & {str(g).lower() for g in claims.get("groups") or []}:
                return claims
        raise AuthError(403, "invalid_token", "This user isn't allowed to use the MCP server.")


def _base_url(request: Request) -> str:
    proto = request.headers.get("x-forwarded-proto", request.url.scheme).split(",")[0].strip()
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.netloc
    return f"{proto}://{host}"


def protected_resource_metadata(request: Request, validator: EntraTokenValidator | None) -> JSONResponse:
    resource = f"{_base_url(request)}{MCP_PATH}"
    body: dict[str, Any] = {"resource": resource, "bearer_methods_supported": ["header"],
                            "resource_name": "Azure Well-Architected Agent"}
    if validator:
        body["authorization_servers"] = [validator.issuer]
        body["scopes_supported"] = [validator.scope_for(resource)]
    return JSONResponse(body, headers={"Cache-Control": "max-age=3600"})


def _challenge(request: Request, validator: EntraTokenValidator, error: AuthError | None) -> JSONResponse:
    base = _base_url(request)
    parts = [f'resource_metadata="{base}{METADATA_PATHS[1]}"', f'scope="{validator.scope_for(base + MCP_PATH)}"']
    if error:
        parts.append(f'error="{error.error}"')
    status = error.status if error else 401
    detail = error.description if error else "Sign in with Microsoft Entra ID to use this MCP server."
    return JSONResponse({"detail": detail}, status_code=status, headers={"WWW-Authenticate": "Bearer " + ", ".join(parts)})


# ---------- Tools ----------


def build_server(dash: Any) -> FastMCP:
    """Create the MCP server; `dash` is the dashboard app module, whose state and helpers the tools reuse."""
    mcp = FastMCP(
        "azure-well-architected",
        instructions=INSTRUCTIONS,
        stateless_http=True,
        json_response=True,
        # Bearer tokens are required, so DNS-rebinding protection for local servers doesn't apply; the
        # Host header is the dashboard's public name, which the SDK's localhost default would reject.
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )
    read_only = ToolAnnotations(readOnlyHint=True, openWorldHint=False)
    records = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False)

    async def call(coro: Any) -> Any:
        """Run a dashboard helper, turning its HTTP errors into tool errors."""
        try:
            return await coro
        except HTTPException as exc:
            raise ValueError(str(exc.detail)) from exc

    def page(items: list[Any], limit: int, offset: int) -> dict[str, Any]:
        limit, offset = max(1, min(limit, MAX_ITEMS)), max(0, offset)
        return {"total": len(items), "offset": offset, "items": items[offset: offset + limit]}

    @mcp.tool(annotations=read_only)
    async def get_scan_summary() -> dict[str, Any]:
        """Latest scan overview: subscriptions and regions covered, findings by pillar and severity, top
        recommendations ranked against the goal profile, estimated savings, spend, cost-target progress,
        collector status, scan age, and tracking counts."""
        data = await dash.summary()
        if "summary" not in data:
            return {"error": "No scan yet. Call run_scan, then try again in about a minute."}
        summary = data["summary"]
        age = datetime.now(timezone.utc) - datetime.fromisoformat(summary["completed_at"])
        return {**summary, "scan_age_hours": round(age.total_seconds() / 3600, 1), "tracking": data.get("tracking")}

    @mcp.tool(annotations=read_only)
    async def get_prioritized_recommendations(
        pillar: Annotated[Literal["Reliability", "Security", "Cost Optimization", "Operational Excellence", "Performance Efficiency"] | None,
                          Field(description="Only this pillar.")] = None,
        application: Annotated[str | None, Field(description="Only findings on this defined application.")] = None,
        theme: Annotated[str | None, Field(description="Only this architecture theme (id or name).")] = None,
        lens: Annotated[Literal["ai", "mission_critical", "app_platform", "data", "saas"] | None,
                        Field(description="Workload lens (see list_lenses): keeps its resource types and weights its pillars.")] = None,
        quick_wins_only: Annotated[bool, Field(description="Only high-impact, low-effort items.")] = False,
        include_suppressed: Annotated[bool, Field(description="Include findings marked accepted risk or dismissed.")] = False,
        limit: Annotated[int, Field(description="Items to return (1-50).")] = 10,
        offset: Annotated[int, Field(description="Items to skip, for paging.")] = 0,
    ) -> dict[str, Any]:
        """Recommendations grouped across resources and ranked against the goal profile, each with score, impact,
        effort, quick-win flag, the reasons for its rank, applications, savings, trade-offs, goal conflicts,
        status, and its source and rule_id (pass both to get_recommendation)."""
        data = await call(dash.recommendations(pillar=pillar, application=application, theme=theme,
                                               quick_wins=quick_wins_only, include_suppressed=include_suppressed, lens=lens))
        return {**page(data["items"], limit, offset), "hidden_findings": data.get("hidden_findings", 0), "lens": data.get("lens")}

    @mcp.tool(annotations=read_only)
    async def list_lenses() -> list[dict[str, Any]]:
        """Workload lenses modelled on the Azure Well-Architected workload guidance (AI, mission-critical, app platform,
        data platform, SaaS): id (for get_prioritized_recommendations), IaC rule set (baseline, for review_iac),
        resource types, pillar weights, and guidance link."""
        return await dash.lenses()

    @mcp.tool(annotations=read_only)
    async def get_recommendation(
        source: Annotated[str, Field(description="The recommendation's source, e.g. 'Azure Advisor'.")],
        rule_id: Annotated[str, Field(description="The recommendation's rule_id.")],
    ) -> dict[str, Any]:
        """One recommendation in full: description, guidance, documentation link, ranking reasons, trade-offs,
        and every affected resource with its applications, region, cost, finding ID, and status."""
        item = await call(dash.recommendation_detail(source, rule_id))
        item["findings"] = item["findings"][:100]
        return item

    @mcp.tool(annotations=read_only)
    async def get_finding_details(finding_id: Annotated[str, Field(description="Finding ID, e.g. F-1a2b3c4d5e6f.")]) -> dict[str, Any]:
        """Full evidence for one finding: resource, region, source rule, description, recommendation, cost,
        savings, utilization, architecture theme, learn-more link, and tracking status."""
        return await call(dash.finding_detail(finding_id.strip()))

    @mcp.tool(annotations=read_only)
    async def get_application_report(application: Annotated[str | None, Field(description="Application name; omit for all.")] = None) -> dict[str, Any]:
        """Per application: resources, 30-day spend, findings by pillar, savings, goal conflicts, and top recommendations."""
        scan, _ = await call(dash.visible_scan())
        return dash.application_report(scan, await dash.state.store.load_profile(), application)

    @mcp.tool(annotations=read_only)
    async def get_architecture_insights(limit: Annotated[int, Field(description="Themes to return (1-15).")] = 8) -> list[dict[str, Any]]:
        """Findings grouped into cross-cutting architecture themes (zone redundancy, network exposure, monitoring,
        identity, idle resources, ...) with scope, applications, cost, typical effort, and trade-offs."""
        return (await call(dash.architecture()))[: max(1, min(limit, 15))]

    @mcp.tool(annotations=read_only)
    async def get_topology(
        application: Annotated[str | None, Field(description="Application name; omit for the whole scanned environment.")] = None,
        include_network: Annotated[bool, Field(description="Include subnets, VNets, NICs, NSGs, and telemetry links.")] = False,
    ) -> dict[str, Any]:
        """Application topology from the latest scan: resources by tier and dependency edges (configured from resource
        settings and managed identity role assignments; observed from Application Insights calls with counts, failures,
        and p95 latency), plus issues computed in code with finding IDs: shared single points of failure, shared
        dependencies, cross-region dependencies, and failing or slow calls."""
        return await call(dash.topology(application=application, network=include_network, detail=False))

    @mcp.tool(annotations=read_only)
    async def get_profile() -> dict[str, Any]:
        """The goal profile: priority and objective per pillar, cost-reduction target, applications, and scan scope."""
        return (await dash.state.store.load_profile()).describe()

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=True))
    async def get_remediation(
        finding_id: Annotated[str, Field(description="Finding ID to fix; for a recommendation, use one of its finding IDs.")],
        regenerate: Annotated[bool, Field(description="Generate again even if a saved version exists.")] = False,
    ) -> dict[str, Any]:
        """Remediation for a finding as Markdown: Azure portal steps, Azure CLI (read-only checks first), a minimal
        Bicep change, and notes on trade-offs and verification. Uses the saved version when there is one;
        otherwise the Well-Architected agent writes it from the resource's live configuration (up to two minutes).
        A proposal only: nothing is applied."""
        scan = await call(dash.require_scan())
        finding = next((f for f in scan.findings if f.id.lower() == finding_id.strip().lower()), None)
        if finding is None:
            raise ValueError(f"Finding {finding_id} isn't in the latest scan.")
        state = await call(dash.remediation(finding.id, dash.RemediationRequest(refresh=regenerate)))
        deadline = time.monotonic() + WAIT_REMEDIATION_S
        while state.get("status") == "generating" and time.monotonic() < deadline:
            await asyncio.sleep(5)
            state = await dash.remediation_status(finding.id)
        if state.get("status") == "error":
            return {"status": "error", "error": state.get("error")}
        record = await dash.state.store.get_remediation(finding.id)
        if state.get("status") == "generating" or not record:
            return {"status": "generating", "note": "Still being written; call get_remediation again in a minute."}
        return {"status": "ready", "finding_id": record.get("finding_id"), "generated_at": record.get("generated_at"),
                "markdown": record.get("markdown", "")}

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=False))
    async def review_iac(
        files: Annotated[dict[str, str], Field(description="Relative path -> file content, e.g. {'main.bicep': '...', 'modules/sql.bicep': '...'}. "
                                                           "Bicep, .bicepparam, ARM JSON, or Terraform (.tf, .tfvars); one language per review. "
                                                           "Include every local module the entry files reference.")],
        baseline: Annotated[str, Field(description="Rule set: Azure.Default (all pillars), Azure.Pillar.<Reliability|Security|CostOptimization|"
                                                   "OperationalExcellence|PerformanceEfficiency>, a workload lens Lens.<ai|mission_critical|"
                                                   "app_platform|data|saas> (all checks kept to the lens's resource types, ranked with its "
                                                   "pillar weights; see list_lenses), or Azure.MCSB.v1 (Bicep and ARM only).")] = "Azure.Default",
        name: Annotated[str, Field(description="Short name for the review.")] = "vscode",
    ) -> dict[str, Any]:
        """Pre-deployment review of infrastructure as code before it's deployed: PSRule for Azure (Bicep, ARM) or
        Trivy (Terraform) checks mapped to the Well-Architected pillars, ranked against the goal profile, with file
        and line, affected resources, documentation links, and parameters that got placeholder values. Nothing is
        deployed. Takes about 30-90 seconds."""
        try:
            normalized = dash.normalize_files(files)
            started = dash._start_iac_review(normalized, (name or "vscode")[:80], baseline)
        except dash.IacError as exc:
            raise ValueError(str(exc)) from exc
        except HTTPException as exc:
            raise ValueError(str(exc.detail)) from exc
        review_id = started["review_id"]
        deadline = time.monotonic() + WAIT_IAC_S
        while dash.state.iac_status.get(review_id, {}).get("status") == "running" and time.monotonic() < deadline:
            await asyncio.sleep(3)
        if dash.state.iac_status.get(review_id, {}).get("status") == "running":
            return {"review_id": review_id, "status": "running", "note": "Still running; call get_iac_review later."}
        return await get_iac_review(review_id)

    @mcp.tool(annotations=read_only)
    async def get_iac_review(
        review_id: Annotated[str, Field(description="Review ID, e.g. iac-20261215-190000-ab12.")],
        pillar: Annotated[str | None, Field(description="Only checks for this pillar.")] = None,
        limit: Annotated[int, Field(description="Checks to return (1-50).")] = 15,
        offset: Annotated[int, Field(description="Checks to skip, for paging.")] = 0,
    ) -> dict[str, Any]:
        """Results of an IaC review: failed checks grouped across resources and ranked against the goal profile,
        with reasons, resources, files and modules, compile errors, and placeholder parameters."""
        review = await call(dash._load_review(review_id.strip()))
        if review.status != "completed":
            return {"review_id": review.review_id, "status": review.status, "error": review.error, "compile_errors": review.compile_errors}
        summary = dash.review_summary(review, await dash.state.store.load_profile())
        summary.pop("resource_list", None)
        items = summary.pop("recommendations")
        if pillar:
            items = [item for item in items if item["pillar"].lower() == pillar.lower()]
        for item in items:
            item["targets"] = item.get("targets", [])[:10]
        return {**summary, "recommendations": page(items, limit, offset)}

    @mcp.tool(annotations=read_only)
    async def list_iac_reviews() -> list[dict[str, Any]]:
        """Recent IaC reviews (from the dashboard, the agent, or this server) with their failure counts."""
        return (await dash.list_iac_reviews())["reviews"][:20]

    @mcp.tool(annotations=read_only)
    async def list_tracked_findings(
        status: Annotated[Literal["Open", "In progress", "Fixed", "Accepted risk", "Dismissed", "Resolved"] | None,
                          Field(description="Only this status.")] = None,
        limit: Annotated[int, Field(description="Items to return (1-50).")] = 20,
        offset: Annotated[int, Field(description="Items to skip, for paging.")] = 0,
    ) -> dict[str, Any]:
        """Findings with a recorded decision (in progress, fixed and awaiting the next scan, accepted risk with its
        reason and review date, dismissed, resolved, or reopened), newest first, with counts by status."""
        data = await dash.list_tracking(status)
        items = [{k: v for k, v in item.items() if k != "history"} for item in data.pop("items")]
        return {**data, **page(items, limit, offset)}

    @mcp.tool(annotations=records)
    async def set_finding_status(
        status: Annotated[Literal["Open", "In progress", "Fixed", "Accepted risk", "Dismissed"],
                          Field(description="New status. Accepted risk and Dismissed need a reason.")],
        finding_ids: Annotated[list[str] | None, Field(description="Finding IDs to update.")] = None,
        source: Annotated[str | None, Field(description="With rule_id: every finding of one recommendation.")] = None,
        rule_id: Annotated[str | None, Field(description="With source: the recommendation's rule_id.")] = None,
        reason: Annotated[str | None, Field(description="The user's reason or note, in their words.")] = None,
        review_by: Annotated[str | None, Field(description="Accepted risk only: date to review again, YYYY-MM-DD.")] = None,
    ) -> dict[str, Any]:
        """Record the user's decision on findings. Fixed is verified by the next scan (Resolved if gone, reopened
        if still detected); accepted-risk and dismissed findings leave the rankings. Only call this when the user
        explicitly asks. It records a decision; it doesn't change Azure."""
        scan = await call(dash.require_scan())
        if finding_ids:
            wanted = {fid.strip().lower() for fid in finding_ids}
            findings = [f for f in scan.findings if f.id.lower() in wanted]
        elif source and rule_id:
            findings = [f for f in scan.findings if f.source.value == source and (f.rule_id or f.title) == rule_id]
        else:
            raise ValueError("Provide finding_ids, or source and rule_id.")
        if not findings:
            raise ValueError("No matching findings in the latest scan.")
        tracking = await dash.state.store.load_tracking()
        review = datetime.strptime(review_by, "%Y-%m-%d").date() if review_by else None
        who = f"{current_user.get() or 'user'} (MCP)"
        try:
            changed = dash.set_status(tracking, findings, dash.Status(status), reason or "", who, review)
        except ValueError as exc:
            raise ValueError(str(exc)) from exc
        await dash.state.store.save_tracking_records(changed)
        return {"updated": len(changed), "status": status, "finding_ids": [r.finding_id for r in changed][:20]}

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=True))
    async def run_scan() -> dict[str, Any]:
        """Start a new read-only scan of the selected subscriptions and regions (about a minute). Call
        get_scan_status to follow it, then get_scan_summary."""
        return await call(dash.start_scan())

    @mcp.tool(annotations=read_only)
    async def get_scan_status() -> dict[str, Any]:
        """Whether a scan is running, and the collector results of the last one this server started."""
        return await dash.scan_status()

    return mcp


# ---------- ASGI endpoint ----------


class McpEndpoint:
    """ASGI app for /mcp: checks the bearer token, then hands the request to the MCP session manager."""

    def __init__(self, get_server: Any):
        self.get_server = get_server  # returns the FastMCP instance running in the app's lifespan
        self._validator: EntraTokenValidator | None = None
        self._settings: tuple[str, ...] = ()

    def validator(self) -> EntraTokenValidator | None:
        # Rebuilt when the settings change (tests), otherwise cached with its signing keys.
        settings = tuple(os.environ.get(name, "") for name in ("WAF_TENANT_ID", "WAF_AUTH_CLIENT_ID", "WAF_MCP_PRINCIPALS", "WAF_MCP_CLIENT_APPS", "WAF_MCP_GROUPS"))
        if self._validator is None or self._settings != settings:
            self._validator, self._settings = EntraTokenValidator.from_env(), settings
        return self._validator

    async def __call__(self, scope, receive, send) -> None:
        request = Request(scope, receive)
        token_user = ""
        if os.environ.get("WAF_REQUIRE_AUTH", "").lower() == "true":
            validator = self.validator()
            if validator is None:
                await JSONResponse({"detail": "The MCP server isn't configured (WAF_TENANT_ID, WAF_AUTH_CLIENT_ID)."}, 503)(scope, receive, send)
                return
            header = request.headers.get("authorization", "")
            if not header.lower().startswith("bearer "):
                await _challenge(request, validator, None)(scope, receive, send)
                return
            try:
                claims = await validator.validate(header[7:].strip())
            except AuthError as exc:
                logger.warning("MCP token rejected: %s", exc.description)
                await _challenge(request, validator, exc)(scope, receive, send)
                return
            token_user = str(claims.get("preferred_username") or claims.get("oid", ""))
        server = self.get_server()
        if server is None:
            await JSONResponse({"detail": "The MCP server isn't running."}, 503)(scope, receive, send)
            return
        reset = current_user.set(token_user)
        try:
            await server.session_manager.handle_request(scope, receive, send)
        finally:
            current_user.reset(reset)
