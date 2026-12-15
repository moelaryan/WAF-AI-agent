"""Agent tools that expose scan results to the model."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from typing import Annotated, Any, Literal

from agent_framework import tool
from pydantic import Field

from .config import subscription_ids_from_env
from .models import ScanResult
from .scanner import run_scan
from .store import load_latest, save_scan
from .summary import build_summary, compact, filter_findings, group_findings

PillarName = Literal["Reliability", "Security", "Cost Optimization", "Operational Excellence", "Performance Efficiency"]
SeverityName = Literal["High", "Medium", "Low"]
MAX_LIMIT = 50

_scan_lock = asyncio.Lock()
_latest: ScanResult | None = None


def _dump(payload: Any) -> str:
    return json.dumps(payload, separators=(",", ":"), default=str, ensure_ascii=False)


def _latest_scan() -> ScanResult | None:
    global _latest
    if _latest is None:
        _latest = load_latest()
    return _latest


def _no_scan() -> str:
    return _dump({"error": "No scan results yet. Call run_environment_scan first."})


def _age(scan: ScanResult) -> str:
    minutes = int((datetime.now(timezone.utc) - scan.completed_at).total_seconds() // 60)
    return f"{minutes} minutes" if minutes < 120 else f"{minutes // 60} hours"


@tool(approval_mode="never_require")
async def run_environment_scan() -> str:
    """Scan the configured Azure subscriptions against the five Well-Architected pillars.

    Collects Azure Advisor, Microsoft Defender for Cloud, Azure Proactive Resiliency Library checks,
    custom Well-Architected rules, and the last 30 days of cost. Read-only; takes about 30-90 seconds.
    Returns a summary with counts by pillar and severity, top recommendations, and estimated savings.
    """
    global _latest
    try:
        subscriptions = subscription_ids_from_env()
    except ValueError as exc:
        return _dump({"error": str(exc)})
    if not subscriptions:
        return _dump({"error": "No subscriptions are configured. Set WAF_SUBSCRIPTION_IDS for the agent."})
    async with _scan_lock:
        result = await run_scan(subscriptions)
        save_scan(result)
        _latest = result
    return _dump(build_summary(result))


@tool(approval_mode="never_require")
def get_scan_summary() -> str:
    """Return the summary of the most recent scan without rescanning: counts by pillar and severity,
    top recommendations grouped across resources, estimated monthly savings, spend, and collector status."""
    scan = _latest_scan()
    if scan is None:
        return _no_scan()
    return _dump({**build_summary(scan), "scan_age": _age(scan)})


@tool(approval_mode="never_require")
def list_findings(
    pillar: Annotated[PillarName | None, Field(description="Filter by Well-Architected pillar.")] = None,
    severity: Annotated[SeverityName | None, Field(description="Filter by severity.")] = None,
    resource_group: Annotated[str | None, Field(description="Exact resource group name.")] = None,
    resource_type: Annotated[str | None, Field(description="Substring of the ARM resource type, e.g. 'storageAccounts'.")] = None,
    source: Annotated[str | None, Field(description="Substring of the source: Advisor, Defender, Resiliency, or rules.")] = None,
    search: Annotated[str | None, Field(description="Case-insensitive text to match in titles and resource names.")] = None,
    grouped: Annotated[bool, Field(description="Group matching findings by recommendation across resources.")] = False,
    limit: Annotated[int, Field(description="Maximum items to return (1-50).")] = 20,
    offset: Annotated[int, Field(description="Number of items to skip, for paging.")] = 0,
) -> str:
    """List findings from the most recent scan, ranked by severity and savings, with optional filters."""
    scan = _latest_scan()
    if scan is None:
        return _no_scan()
    matches = filter_findings(
        scan.findings,
        pillar=pillar,
        severity=severity,
        resource_group=resource_group,
        resource_type=resource_type,
        source=source,
        search=search,
    )
    limit = max(1, min(limit, MAX_LIMIT))
    offset = max(0, offset)
    items = group_findings(matches) if grouped else [compact(f) for f in matches]
    return _dump({"total_matching": len(items), "offset": offset, "items": items[offset : offset + limit]})


@tool(approval_mode="never_require")
def get_finding_details(
    finding_id: Annotated[str, Field(description="Finding ID from a previous tool result, e.g. 'F-1a2b3c4d5e6f'.")],
) -> str:
    """Return the full evidence for one finding: description, recommendation, resource details, cost,
    savings, source rule, and learn-more link."""
    scan = _latest_scan()
    if scan is None:
        return _no_scan()
    finding = next((f for f in scan.findings if f.id.lower() == finding_id.strip().lower()), None)
    if finding is None:
        return _dump({"error": f"Finding {finding_id} not found in scan {scan.scan_id}."})
    related = sum(1 for f in scan.findings if f.source == finding.source and f.rule_id == finding.rule_id) - 1
    return _dump({**finding.model_dump(mode="json", exclude_none=True), "other_resources_with_same_issue": related})


@tool(approval_mode="never_require")
def get_cost_summary() -> str:
    """Return actual spend for the last 30 days from the most recent scan, by service, resource group,
    and top resources."""
    scan = _latest_scan()
    if scan is None:
        return _no_scan()
    if scan.cost is None:
        status = next((s for s in scan.collectors if s.name == "Azure Cost Management"), None)
        return _dump({"error": "Cost data wasn't available in the last scan.", "detail": status.error if status else None})
    return _dump(scan.cost.model_dump(mode="json"))


TOOLS = [run_environment_scan, get_scan_summary, list_findings, get_finding_details, get_cost_summary]
