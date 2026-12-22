"""Agent tools that expose scans, the goal profile, prioritization, remediation context, and IaC reviews to the model."""

from __future__ import annotations

import asyncio
import json
import os
import posixpath
import time
from datetime import datetime, timezone
from typing import Annotated, Any, Literal

from agent_framework import tool
from pydantic import Field, ValidationError

from .applications import build_index, discover
from .arm import ArmClient
from .config import scan_scope, scope_management_groups
from .iac import (
    IacError, IacReview, analyze, analyzer_available, check_baseline, detect_language, normalize_files, review_summary,
    validate_references,
)
from .lenses import list_lenses
from .models import Pillar, ScanResult
from .prioritize import application_report, architecture_insights, rank_recommendations
from .profile import Application, Criticality, Priority, Profile
from .remediation import remediation_context
from .scanner import run_scan
from .store import ApiStore, Store, create_store
from .summary import build_summary, compact, filter_findings, group_findings
from .themes import theme_for
from .topology import topology_view
from .tracking import Status, TrackingRecord, set_status, status_of, summarize as tracking_summary, visible_findings

PillarName = Literal["Reliability", "Security", "Cost Optimization", "Operational Excellence", "Performance Efficiency"]
SeverityName = Literal["High", "Medium", "Low"]
PriorityName = Literal["High", "Medium", "Low", "Off"]
CriticalityName = Literal["Mission-critical", "Business-critical", "Standard", "Non-production"]
StatusName = Literal["Open", "In progress", "Fixed", "Accepted risk", "Dismissed"]
LensName = Literal["ai", "mission_critical", "app_platform", "data", "saas"]
MAX_LIMIT = 50

_scan_lock = asyncio.Lock()
_latest: ScanResult | None = None
_store: Store | None = None
_credential: Any = None


def _dump(payload: Any) -> str:
    return json.dumps(payload, separators=(",", ":"), default=str, ensure_ascii=False)


def _credential_instance() -> Any:
    global _credential
    if _credential is None:
        from azure.identity import DefaultAzureCredential

        _credential = DefaultAzureCredential()
    return _credential


def _store_instance() -> Store:
    global _store
    if _store is None:
        remote = os.environ.get("WAF_STORE_URL") or os.environ.get("WAF_COSMOS_ENDPOINT")
        _store = create_store(_credential_instance() if remote else None)
    return _store


async def _latest_scan() -> ScanResult | None:
    """The newest scan in the shared store; cached until another process saves a newer one."""
    global _latest
    store = _store_instance()
    scan_id = await store.latest_scan_id()
    if scan_id is None:
        return None
    if _latest is None or _latest.scan_id != scan_id:
        _latest = await store.load_scan(scan_id)
    return _latest


async def _current_profile() -> Profile:
    return await _store_instance().load_profile()


async def _tracking() -> dict[str, TrackingRecord]:
    return await _store_instance().load_tracking()


async def _visible_scan(include_suppressed: bool = False) -> tuple[ScanResult | None, dict[str, TrackingRecord]]:
    """The latest scan without accepted-risk and dismissed findings, and the tracking records."""
    scan = await _latest_scan()
    if scan is None:
        return None, {}
    tracking = await _tracking()
    return visible_findings(scan, tracking, include_suppressed), tracking


async def _save(profile: Profile) -> None:
    await _store_instance().save_profile(profile.touch())

def _no_scan() -> str:
    return _dump({"error": "No scan results yet. Call run_environment_scan first."})


def _age(scan: ScanResult) -> str:
    minutes = int((datetime.now(timezone.utc) - scan.completed_at).total_seconds() // 60)
    return f"{minutes} minutes" if minutes < 120 else f"{minutes // 60} hours"


def _page(items: list[Any], limit: int, offset: int) -> dict[str, Any]:
    limit, offset = max(1, min(limit, MAX_LIMIT)), max(0, offset)
    return {"total_matching": len(items), "offset": offset, "items": items[offset : offset + limit]}


# Scans and findings -------------------------------------------------------------------------------


@tool(approval_mode="never_require")
async def run_environment_scan() -> str:
    """Scan the selected Azure subscriptions (and every subscription under selected management groups) and
    regions against the five Well-Architected pillars.

    Collects Azure Advisor, Microsoft Defender for Cloud, Azure Proactive Resiliency Library checks,
    custom Well-Architected rules, 14 days of utilization from Azure Monitor (CPU, memory, disk, storage,
    and throughput for compute, database, cache, and AKS resources), resource tags, and the
    last 30 days of cost. Read-only; takes about 30-90 seconds. Updates finding statuses (findings marked
    Fixed are verified). Returns a summary ranked against the user's goal profile.
    """
    global _latest
    profile = await _current_profile()
    try:
        subscriptions, regions = scan_scope(profile)
    except ValueError as exc:
        return _dump({"error": str(exc)})
    management_groups = scope_management_groups(profile)
    if not subscriptions and not management_groups:
        return _dump({"error": "No subscriptions are selected. Choose them on the dashboard's Goals & apps page, or set WAF_SUBSCRIPTION_IDS."})
    async with _scan_lock:
        try:
            result = await run_scan(subscriptions, credential=_credential_instance(), previous=await _latest_scan(), regions=regions,
                                    management_group_ids=management_groups)
        except ValueError as exc:
            return _dump({"error": str(exc)})
        await _store_instance().save_scan_and_reconcile(result)
        _latest = result
    scan, tracking = await _visible_scan()
    return _dump({**build_summary(scan, profile=profile), "tracking": tracking_summary(tracking, result)})


@tool(approval_mode="never_require")
async def get_scan_summary() -> str:
    """Return the most recent scan's overview without rescanning: findings by pillar and severity, top
    recommendations ranked against the goal profile, estimated savings, spend, cost-target progress,
    and collector status."""
    scan, tracking = await _visible_scan()
    if scan is None:
        return _no_scan()
    return _dump({**build_summary(scan, profile=await _current_profile()), "scan_age": _age(scan),
                  "tracking": tracking_summary(tracking, scan)})


@tool(approval_mode="never_require")
async def list_findings(
    pillar: Annotated[PillarName | None, Field(description="Filter by Well-Architected pillar.")] = None,
    severity: Annotated[SeverityName | None, Field(description="Filter by severity.")] = None,
    resource_group: Annotated[str | None, Field(description="Exact resource group name.")] = None,
    resource_type: Annotated[str | None, Field(description="Substring of the ARM resource type, e.g. 'storageAccounts'.")] = None,
    source: Annotated[str | None, Field(description="Substring of the source: Advisor, Defender, Resiliency, or rules.")] = None,
    application: Annotated[str | None, Field(description="Name of an application defined in the profile.")] = None,
    search: Annotated[str | None, Field(description="Case-insensitive text to match in titles and resource names.")] = None,
    grouped: Annotated[bool, Field(description="Group matching findings by recommendation across resources.")] = False,
    include_suppressed: Annotated[bool, Field(description="Include findings marked accepted risk or dismissed.")] = False,
    limit: Annotated[int, Field(description="Maximum items to return (1-50).")] = 20,
    offset: Annotated[int, Field(description="Number of items to skip, for paging.")] = 0,
) -> str:
    """List individual resource-level findings from the most recent scan with optional filters,
    ordered by severity and savings, each with its tracking status. For goal-ranked recommendations use
    get_prioritized_recommendations."""
    scan, tracking = await _visible_scan(include_suppressed)
    if scan is None:
        return _no_scan()
    matches = filter_findings(
        scan.findings, pillar=pillar, severity=severity, resource_group=resource_group,
        resource_type=resource_type, source=source, search=search,
    )
    if application:
        profile = await _current_profile()
        app = profile.application(application)
        if app is None:
            return _dump({"error": f"No application named {application!r}.", "defined": [a.name for a in profile.applications]})
        index = build_index(scan, profile)
        matches = [f for f in matches if app in index.apps_for(f.resource_id, f.resource_group)]
    items = group_findings(matches) if grouped else [{**compact(f), "status": status_of(tracking, f.id).value} for f in matches]
    return _dump(_page(items, limit, offset))


@tool(approval_mode="never_require")
async def get_finding_details(
    finding_id: Annotated[str, Field(description="Finding ID from a previous tool result, e.g. 'F-1a2b3c4d5e6f'.")],
) -> str:
    """Return the full evidence for one finding: description, recommendation, resource details, cost,
    savings, source rule, architecture theme, and learn-more link."""
    scan = await _latest_scan()
    if scan is None:
        return _no_scan()
    finding = next((f for f in scan.findings if f.id.lower() == finding_id.strip().lower()), None)
    if finding is None:
        return _dump({"error": f"Finding {finding_id} not found in scan {scan.scan_id}."})
    related = sum(1 for f in scan.findings if f.source == finding.source and f.rule_id == finding.rule_id) - 1
    record = (await _tracking()).get(finding.id)
    return _dump({
        **finding.model_dump(mode="json", exclude_none=True),
        "theme": theme_for(finding).name,
        "other_resources_with_same_issue": related,
        "tracking": record.model_dump(mode="json", exclude={"history"}) if record else {"status": "Open"},
    })


@tool(approval_mode="never_require")
async def get_cost_summary() -> str:
    """Return actual spend for the last 30 days from the most recent scan, by service, resource group,
    and top resources."""
    scan = await _latest_scan()
    if scan is None:
        return _no_scan()
    if scan.cost is None:
        status = next((s for s in scan.collectors if s.name == "Azure Cost Management"), None)
        return _dump({"error": "Cost data wasn't available in the last scan.", "detail": status.error if status else None})
    return _dump(scan.cost.model_dump(mode="json"))


# Goal profile -------------------------------------------------------------------------------------


@tool(approval_mode="never_require")
async def get_profile() -> str:
    """Return the goal profile: priority and objective for each pillar, the cost-reduction target, and
    defined applications with their criticality and scope."""
    return _dump((await _current_profile()).describe())


@tool(approval_mode="never_require")
async def set_pillar_goal(
    pillar: Annotated[PillarName, Field(description="Pillar to update.")],
    priority: Annotated[PriorityName, Field(description="High, Medium, Low, or Off (exclude the pillar from recommendations).")],
    objective: Annotated[str | None, Field(description="The user's business objective in their words, e.g. '99.95% availability for checkout'.")] = None,
) -> str:
    """Set the priority and business objective for one Well-Architected pillar. Only call this with values
    the user stated or confirmed."""
    profile = (await _current_profile()).model_copy(deep=True)
    goal = profile.goals[Pillar(pillar)]
    goal.priority = Priority(priority)
    if objective is not None:
        goal.objective = objective.strip()[:500]
    await _save(profile)
    return _dump({"updated": pillar, "profile": profile.describe()})


@tool(approval_mode="never_require")
async def set_cost_reduction_target(
    percent: Annotated[float | None, Field(description="Target monthly spend reduction in percent (0-100), or null to clear.")],
) -> str:
    """Set the monthly cost-reduction target used to report progress from identified savings."""
    profile = (await _current_profile()).model_copy(deep=True)
    if percent is not None and not 0 <= percent <= 100:
        return _dump({"error": "percent must be between 0 and 100."})
    profile.cost_reduction_target_percent = percent
    await _save(profile)
    return _dump({"cost_reduction_target_percent": percent})


@tool(approval_mode="never_require")
async def discover_applications() -> str:
    """Suggest application definitions from application-like tags and resource groups in the latest scan,
    with resource counts, findings, and spend. Suggestions only; confirm with the user before defining."""
    scan = await _latest_scan()
    if scan is None:
        return _no_scan()
    return _dump(discover(scan, await _current_profile()))


@tool(approval_mode="never_require")
async def define_application(
    name: Annotated[str, Field(description="Application name.")],
    resource_groups: Annotated[list[str] | None, Field(description="Resource groups that belong to the application.")] = None,
    tag_key: Annotated[str | None, Field(description="Tag key that identifies the application's resources.")] = None,
    tag_value: Annotated[str | None, Field(description="Tag value; '*' matches any value.")] = None,
    criticality: Annotated[CriticalityName, Field(description="Business criticality.")] = "Standard",
    description: Annotated[str | None, Field(description="What the application does, for context.")] = None,
    subscriptions: Annotated[list[str] | None, Field(description="Subscription IDs whose resources all belong to the application.")] = None,
    regions: Annotated[list[str] | None, Field(description="Only resources in these regions, e.g. eastus2.")] = None,
    resource_types: Annotated[list[str] | None, Field(description="Only these ARM resource types, e.g. microsoft.web/sites.")] = None,
) -> str:
    """Create or replace an application in the goal profile. Resource groups, a tag, and subscriptions select
    its resources; regions and resource types narrow them (or, alone, select every matching resource).
    Findings on its resources are ranked by its criticality and reported per application."""
    if not (resource_groups or tag_key or subscriptions or regions or resource_types):
        return _dump({"error": "Provide resource_groups, tag_key, subscriptions, regions, or resource_types."})
    try:
        app = Application(
            name=name.strip(), description=(description or "").strip()[:500], criticality=Criticality(criticality),
            resource_groups=resource_groups or [], tags={tag_key.strip(): (tag_value or "*").strip()} if tag_key else {},
            subscriptions=subscriptions or [], regions=regions or [], resource_types=resource_types or [],
        )
    except ValidationError as exc:
        return _dump({"error": str(exc)[:500]})
    profile = (await _current_profile()).model_copy(deep=True)
    profile.applications = [a for a in profile.applications if a.name.lower() != app.name.lower()] + [app]
    await _save(profile)
    result: dict[str, Any] = {"defined": app.model_dump(mode="json", exclude_defaults=True)}
    scan = await _latest_scan()
    if scan is not None:
        unknown = [g for g in app.resource_groups if g.lower() not in scan.resource_groups]
        if unknown:
            result["warning"] = f"These resource groups weren't found in the latest scan: {unknown}"
    return _dump(result)


@tool(approval_mode="never_require")
async def remove_application(name: Annotated[str, Field(description="Application name to remove.")]) -> str:
    """Remove an application from the goal profile."""
    profile = (await _current_profile()).model_copy(deep=True)
    remaining = [a for a in profile.applications if a.name.lower() != name.strip().lower()]
    if len(remaining) == len(profile.applications):
        return _dump({"error": f"No application named {name!r}."})
    profile.applications = remaining
    await _save(profile)
    return _dump({"removed": name})


# Prioritized recommendations ---------------------------------------------------------------------


@tool(approval_mode="never_require")
async def get_prioritized_recommendations(
    pillar: Annotated[PillarName | None, Field(description="Only this pillar.")] = None,
    application: Annotated[str | None, Field(description="Only findings on this defined application.")] = None,
    theme: Annotated[str | None, Field(description="Only this architecture theme (name or id from get_architecture_insights).")] = None,
    lens: Annotated[LensName | None, Field(description="Workload lens (see list_workload_lenses): keeps findings on the lens's resource types and weights the pillars it emphasizes.")] = None,
    quick_wins_only: Annotated[bool, Field(description="Only high-impact, low-effort recommendations.")] = False,
    include_suppressed: Annotated[bool, Field(description="Include findings marked accepted risk or dismissed.")] = False,
    limit: Annotated[int, Field(description="Maximum items to return (1-50).")] = 10,
    offset: Annotated[int, Field(description="Number of items to skip, for paging.")] = 0,
) -> str:
    """Recommendations grouped across resources and ranked against the goal profile. Each item has a
    score, impact, effort, quick-win flag, the reasons for its rank, affected applications, savings,
    cross-pillar trade-offs including conflicts with the user's High-priority goals, and tracking status.
    Accepted-risk and dismissed findings are excluded unless include_suppressed is true."""
    scan, tracking = await _visible_scan(include_suppressed)
    if scan is None:
        return _no_scan()
    profile = await _current_profile()
    if application and profile.application(application) is None:
        return _dump({"error": f"No application named {application!r}.", "defined": [a.name for a in profile.applications]})
    try:
        ranked = rank_recommendations(scan, profile, pillar=pillar, application=application, theme=theme,
                                      quick_wins_only=quick_wins_only, tracking=tracking, lens=lens)
    except ValueError as exc:
        return _dump({"error": str(exc)})
    return _dump({**_page(ranked, limit, offset), "profile_is_default": profile.is_default()})


@tool(approval_mode="never_require")
async def list_workload_lenses() -> str:
    """Workload lenses modelled on the Azure Well-Architected workload guidance (AI, mission-critical, app
    platform, data platform, SaaS): each with its id (for get_prioritized_recommendations), IaC rule set id (for
    review_iac), resource types, pillar weights, and guidance link."""
    return _dump(list_lenses())


@tool(approval_mode="never_require")
async def get_application_report(
    application: Annotated[str | None, Field(description="Application name; omit for all defined applications.")] = None,
) -> str:
    """Application-level view: footprint, spend, findings by pillar, savings, goal conflicts, and the
    top recommendations for each defined application (accepted-risk and dismissed findings excluded)."""
    scan, _ = await _visible_scan()
    if scan is None:
        return _no_scan()
    return _dump(application_report(scan, await _current_profile(), application))


@tool(approval_mode="never_require")
async def get_architecture_insights(
    limit: Annotated[int, Field(description="Maximum themes to return (1-15).")] = 8,
) -> str:
    """Architecture-level view: findings grouped into cross-cutting themes (for example zone redundancy,
    network exposure, monitoring) with scope, applications, cost, typical effort, trade-offs, and goal conflicts."""
    scan, _ = await _visible_scan()
    if scan is None:
        return _no_scan()
    return _dump(architecture_insights(scan, await _current_profile())[: max(1, min(limit, 15))])


@tool(approval_mode="never_require")
async def get_topology(
    application: Annotated[str | None, Field(description="Application name; omit for the whole scanned environment.")] = None,
    include_network: Annotated[bool, Field(description="Include subnets, VNets, NICs, NSGs, and telemetry links.")] = False,
) -> str:
    """Application topology from the latest scan: resources by tier (edge, compute, data, external, network,
    monitoring) and dependency edges (configured: hosting, private endpoints, managed identity role assignments,
    gateway backends, networking; observed: Application Insights calls with counts, failures, and p95 latency).
    Includes topology issues computed in code with finding IDs: single points of failure shared by several
    dependents, shared dependencies (blast radius), cross-region dependencies, and failing or slow calls."""
    scan, tracking = await _visible_scan()
    if scan is None:
        return _no_scan()
    profile = await _current_profile()
    try:
        view = topology_view(scan, profile, application, include_network=include_network, detail=False, tracking=tracking)
    except KeyError:
        return _dump({"error": f"No application named {application!r}.", "defined": [a.name for a in profile.applications]})
    return _dump(view)


@tool(approval_mode="never_require")
async def get_remediation_context(
    finding_id: Annotated[str, Field(description="Finding ID to remediate, e.g. 'F-1a2b3c4d5e6f'.")],
) -> str:
    """Evidence for writing remediation: the finding, the resource's live configuration (trimmed), the
    newest stable API version for Bicep, likely read-only properties, every resource with the same issue,
    effort, and trade-offs. Read-only."""
    scan = await _latest_scan()
    if scan is None:
        return _no_scan()
    finding = next((f for f in scan.findings if f.id.lower() == finding_id.strip().lower()), None)
    if finding is None:
        return _dump({"error": f"Finding {finding_id} not found in scan {scan.scan_id}."})
    async with ArmClient(_credential_instance()) as arm:
        return _dump(await remediation_context(arm, scan, finding))


# Tracking -----------------------------------------------------------------------------------------


@tool(approval_mode="never_require")
async def set_finding_status(
    status: Annotated[StatusName, Field(description="New status. Accepted risk and Dismissed need a reason.")],
    finding_ids: Annotated[list[str] | None, Field(description="Finding IDs to update.")] = None,
    source: Annotated[str | None, Field(description="With rule_id: update every finding of one recommendation (its source).")] = None,
    rule_id: Annotated[str | None, Field(description="With source: the recommendation's rule_id from get_prioritized_recommendations.")] = None,
    reason: Annotated[str | None, Field(description="The user's reason or note, in their words.")] = None,
    review_by: Annotated[str | None, Field(description="Accepted risk only: date to review again, YYYY-MM-DD.")] = None,
) -> str:
    """Record the user's decision on findings: In progress, Fixed (the next scan verifies it and marks it
    Resolved, or reopens it), Accepted risk (with a reason and optional review date), Dismissed (not
    applicable, with a reason), or Open. Accepted-risk and dismissed findings leave the rankings. Only call
    this when the user explicitly asks to change a status; it doesn't change anything in Azure."""
    scan = await _latest_scan()
    if scan is None:
        return _no_scan()
    if finding_ids:
        wanted = {fid.strip().lower() for fid in finding_ids}
        findings = [f for f in scan.findings if f.id.lower() in wanted]
        missing = sorted(wanted - {f.id.lower() for f in findings})
    elif source and rule_id:
        findings = [f for f in scan.findings if f.source.value.lower() == source.strip().lower() and (f.rule_id or f.title) == rule_id.strip()]
        missing = [] if findings else [f"{source}/{rule_id}"]
    else:
        return _dump({"error": "Provide finding_ids, or source and rule_id for a whole recommendation."})
    if not findings:
        return _dump({"error": "No matching findings in the latest scan.", "not_found": missing})
    try:
        review_date = datetime.strptime(review_by, "%Y-%m-%d").date() if review_by else None
        records = await _tracking()
        changed = set_status(records, findings, Status(status), reason or "", "agent (on the user's request)", review_date)
    except ValueError as exc:
        return _dump({"error": str(exc)})
    await _store_instance().save_tracking_records(changed)
    return _dump({"updated": len(changed), "status": status, "finding_ids": [r.finding_id for r in changed][:20],
                  **({"not_found": missing} if missing else {})})


@tool(approval_mode="never_require")
async def list_tracked_findings(
    status: Annotated[Literal["Open", "In progress", "Fixed", "Accepted risk", "Dismissed", "Resolved"] | None,
                      Field(description="Only this status.")] = None,
    limit: Annotated[int, Field(description="Maximum items to return (1-50).")] = 20,
    offset: Annotated[int, Field(description="Number of items to skip, for paging.")] = 0,
) -> str:
    """Findings with a recorded status (in progress, fixed and awaiting verification, accepted risk,
    dismissed, resolved, or reopened), newest first, with reasons, review dates, and counts by status."""
    scan = await _latest_scan()
    tracking = await _tracking()
    records = sorted(tracking.values(), key=lambda r: r.updated_at, reverse=True)
    if status:
        records = [r for r in records if r.effective_status().value == status]
    items = [{**r.model_dump(mode="json", exclude={"history"}), "effective_status": r.effective_status().value} for r in records]
    return _dump({**tracking_summary(tracking, scan), **_page(items, limit, offset)})


# Infrastructure as Code review ----------------------------------------------------------------------

BaselineName = Literal[
    "Azure.Default", "Azure.Pillar.Reliability", "Azure.Pillar.Security", "Azure.Pillar.CostOptimization",
    "Azure.Pillar.OperationalExcellence", "Azure.Pillar.PerformanceEfficiency", "Azure.MCSB.v1",
    "Lens.ai", "Lens.mission_critical", "Lens.app_platform", "Lens.data", "Lens.saas",
]
IAC_WAIT_S = 240
SOURCE_LINES = 200


def _iac_view(review: IacReview, profile: Profile, pillar: str | None, limit: int, offset: int) -> dict[str, Any]:
    summary = review_summary(review, profile)
    items = summary.pop("recommendations")
    if pillar:
        items = [item for item in items if item["pillar"].lower() == pillar.lower()]
    for item in items:
        item["targets"] = item["targets"][:10]
    summary.pop("resource_list")
    summary["resources_evaluated"] = [f"{r.type} {r.name}" + (f" (module {'/'.join(r.module_path)})" if r.module_path else "")
                                      for r in review.resources][:50]
    return {**summary, "recommendations": _page(items, limit, offset)}


@tool(approval_mode="never_require")
async def review_iac(
    files: Annotated[dict[str, str], Field(description="Map of relative file path to file content, e.g. {'main.bicep': '...', 'modules/sql.bicep': '...'} or {'main.tf': '...', 'modules/net/main.tf': '...', 'terraform.tfvars': '...'}. Bicep, .bicepparam, and ARM JSON, or Terraform .tf and .tfvars (not both).")],
    baseline: Annotated[BaselineName, Field(description="Rule set: Azure.Default (all pillars, or all Trivy checks for Terraform), a single-pillar baseline, or a workload lens (Lens.ai, Lens.mission_critical, Lens.app_platform, Lens.data, Lens.saas: all checks, kept to the lens's resource types and ranked with its pillar weights). Azure.MCSB.v1 is Bicep/ARM only.")] = "Azure.Default",
    name: Annotated[str, Field(description="Short name for the review.")] = "chat",
) -> str:
    """Review IaC before deployment: Bicep or ARM templates with PSRule for Azure, or Terraform with Trivy's
    Azure checks (static, no init or plan), mapped to the Well-Architected pillars. Takes about 30-90 seconds.
    Returns failed checks ranked against the goal profile, with affected resources, files and lines, and the
    parameters or variables that had no values."""
    try:
        files = normalize_files(files)
        language = detect_language(files)
        check_baseline(language, baseline)
        validate_references(files)
    except IacError as exc:
        return _dump({"error": str(exc)})
    store = _store_instance()
    if isinstance(store, ApiStore):
        started = await store.start_iac_review(files, name[:80], baseline)
        review_id = (started or {}).get("review_id")
        if not review_id:
            return _dump({"error": "The dashboard didn't start the review.", "detail": started})
        deadline = time.monotonic() + IAC_WAIT_S
        status: dict[str, Any] | None = None
        while time.monotonic() < deadline:
            await asyncio.sleep(5)
            status = await store.iac_review_status(review_id)
            if status and status.get("status") != "running":
                break
        if not status or status.get("status") == "running":
            return _dump({"review_id": review_id, "status": "running", "note": "Still running; call get_iac_review later."})
        review = await store.load_iac_review(review_id)
    elif analyzer_available(language)[0]:
        review = await asyncio.to_thread(analyze, files, name[:80], baseline)
        await store.save_iac_review(review)
    else:
        tooling = "Trivy" if language == "terraform" else "the Bicep CLI and PSRule for Azure"
        return _dump({"error": f"IaC review runs in the dashboard (it needs {tooling}), and WAF_STORE_URL isn't set."})
    if review is None:
        return _dump({"error": "The review finished but couldn't be loaded."})
    if review.status != "completed":
        return _dump({"review_id": review.review_id, "status": review.status, "error": review.error, "compile_errors": review.compile_errors})
    return _dump(_iac_view(review, await _current_profile(), None, 15, 0))


@tool(approval_mode="never_require")
async def list_iac_reviews() -> str:
    """List recent IaC reviews (uploaded on the dashboard or run from chat) with their failure counts."""
    return _dump(await _store_instance().list_iac_reviews(limit=20))


@tool(approval_mode="never_require")
async def get_iac_review(
    review_id: Annotated[str, Field(description="Review ID, e.g. 'iac-20261215-190000-ab12'.")],
    pillar: Annotated[PillarName | None, Field(description="Only rules for this pillar.")] = None,
    limit: Annotated[int, Field(description="Maximum rules to return (1-50).")] = 15,
    offset: Annotated[int, Field(description="Number of rules to skip, for paging.")] = 0,
) -> str:
    """Results of an IaC review: failed checks (PSRule for Azure for Bicep and ARM, Trivy for Terraform) grouped across resources and ranked against the goal
    profile (with reasons, affected resources, template and module), files, entry points, placeholder
    parameters, compile errors, and trade-offs."""
    try:
        review = await _store_instance().load_iac_review(review_id.strip())
    except ValueError as exc:
        return _dump({"error": str(exc)})
    if review is None:
        return _dump({"error": f"No IaC review {review_id}. Call list_iac_reviews."})
    if review.status != "completed":
        return _dump({"review_id": review.review_id, "status": review.status, "error": review.error, "compile_errors": review.compile_errors})
    return _dump(_iac_view(review, await _current_profile(), pillar, limit, offset))


@tool(approval_mode="never_require")
async def get_iac_source(
    review_id: Annotated[str, Field(description="Review ID.")],
    path: Annotated[str, Field(description="File path as listed in the review, e.g. 'modules/sql.bicep'.")],
    start_line: Annotated[int, Field(description="First line to return (1-based).")] = 1,
    max_lines: Annotated[int, Field(description="Maximum lines to return (1-200).")] = 200,
) -> str:
    """Return lines of an uploaded IaC file with line numbers, so fixes can reference exact code."""
    try:
        review = await _store_instance().load_iac_review(review_id.strip())
    except ValueError as exc:
        return _dump({"error": str(exc)})
    if review is None:
        return _dump({"error": f"No IaC review {review_id}."})
    text = review.sources.get(posixpath.normpath(path.strip().replace("\\", "/")))
    if text is None:
        return _dump({"error": f"No file {path!r} in the review.", "files": review.files})
    lines = text.splitlines()
    start = max(1, start_line)
    end = min(len(lines), start + max(1, min(max_lines, SOURCE_LINES)) - 1)
    numbered = "\n".join(f"{n:4}: {lines[n - 1]}" for n in range(start, end + 1))
    return _dump({"path": path, "total_lines": len(lines), "start_line": start, "end_line": end, "text": numbered})


TOOLS = [
    run_environment_scan,
    get_scan_summary,
    get_prioritized_recommendations,
    list_workload_lenses,
    get_application_report,
    get_architecture_insights,
    get_topology,
    list_findings,
    get_finding_details,
    get_remediation_context,
    get_cost_summary,
    get_profile,
    set_pillar_goal,
    set_cost_reduction_target,
    discover_applications,
    define_application,
    remove_application,
    set_finding_status,
    list_tracked_findings,
    review_iac,
    list_iac_reviews,
    get_iac_review,
    get_iac_source,
]
