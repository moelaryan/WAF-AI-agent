"""Runs all collectors, then merges, de-duplicates, enriches, and ranks findings."""

from __future__ import annotations

import asyncio
import logging
import time
from collections import defaultdict
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta, timezone
from typing import Any, TypeVar

from azure.core.credentials import TokenCredential

from .access import resolve_management_groups
from .arm import ArmClient
from .collectors import CollectorOutput, ScanContext, advisor, aprl, cost, defender, metrics, rules
from .collectors import topology as topology_collector
from .collectors.inventory import Inventory, collect_inventory, in_regions
from .dedupe import find_duplicate
from .models import PILLAR_ORDER, SEVERITY_RANK, CollectorStatus, Finding, Pillar, ScanResult, Source
from .topology import link_related

logger = logging.getLogger(__name__)
T = TypeVar("T")
COST_REUSE_WINDOW = timedelta(hours=24)

FINDING_COLLECTORS: dict[str, Callable[[ArmClient, ScanContext], Awaitable[CollectorOutput]]] = {
    "Azure Advisor": advisor.collect,
    "Microsoft Defender for Cloud": defender.collect,
    "Azure Proactive Resiliency Library": aprl.collect,
    "WAF agent rules": rules.collect,
    "Azure Monitor metrics": metrics.collect,
}


async def _timed(name: str, call: Callable[[], Awaitable[T]]) -> tuple[CollectorStatus, T | None]:
    started = time.perf_counter()
    try:
        result = await call()
    except Exception as exc:
        logger.exception("collector %s failed", name)
        return CollectorStatus(name=name, ok=False, error=str(exc)[:500], duration_s=round(time.perf_counter() - started, 1)), None
    status = CollectorStatus(name=name, ok=True, duration_s=round(time.perf_counter() - started, 1))
    if isinstance(result, CollectorOutput):
        status.findings = len(result.findings)
        status.notes = result.notes
    return status, result


def sort_key(finding: Finding) -> tuple[Any, ...]:
    return (-SEVERITY_RANK[finding.severity], -(finding.monthly_savings or 0), PILLAR_ORDER.index(finding.pillar), finding.title)


def merge_findings(
    outputs: list[CollectorOutput],
    cost_by_resource: dict[str, float],
    currency: str | None,
    locations: dict[str, str] | None = None,
    regions: set[str] | None = None,
) -> list[Finding]:
    locations, regions = locations or {}, regions or set()
    findings: dict[str, Finding] = {}
    for output in outputs:
        for finding in output.findings:
            finding.location = finding.location or locations.get(finding.resource_id.lower(), "")
            if in_regions(finding.location, regions):
                findings.setdefault(finding.id, finding)

    advisor_by_resource: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings.values():
        if finding.source == Source.ADVISOR:
            advisor_by_resource[finding.resource_id.lower()].append(finding)

    merged: list[Finding] = []
    for finding in findings.values():
        same_resource = advisor_by_resource.get(finding.resource_id.lower(), [])
        # Custom rules only fill gaps, so any Advisor finding on the same resource and pillar wins.
        if finding.source == Source.RULES and any(a.pillar == finding.pillar for a in same_resource):
            continue
        # Utilization backs up Advisor's rightsizing (Cost or Performance) on the same resource rather than
        # repeating it; other utilization findings, such as storage nearly full or throttling, stand on their own.
        if (finding.source == Source.METRICS and finding.pillar in (Pillar.COST, Pillar.PERFORMANCE)
                and finding.rule_id.endswith(("-LOW", "-HIGH"))
                and (primary := next((a for a in same_resource if a.pillar == finding.pillar), None))):
            primary.evidence["utilization"] = finding.evidence.get("utilization")
            primary.evidence.setdefault("also_reported_by", []).append(f"{finding.source.value} {finding.rule_id}")
            continue
        if finding.source == Source.APRL and (primary := find_duplicate(finding, same_resource)):
            primary.evidence.setdefault("also_reported_by", []).append(f"{finding.source.value} {finding.rule_id}")
            continue
        merged.append(finding)

    for finding in merged:
        resource_cost = cost_by_resource.get(finding.resource_id.lower())
        if resource_cost is None:
            continue
        finding.monthly_cost = round(resource_cost, 2)
        rule = rules.RULES_BY_ID.get(finding.rule_id) if finding.source == Source.RULES else None
        if rule and rule.savings_is_resource_cost and finding.monthly_savings is None and resource_cost > 0:
            finding.monthly_savings = round(resource_cost, 2)
        ratio = finding.evidence.get("savings_ratio") if finding.source == Source.METRICS else None
        if ratio and finding.monthly_savings is None and resource_cost > 0:
            finding.monthly_savings = round(resource_cost * float(ratio), 2)
        if finding.currency is None and currency:
            finding.currency = currency
    return sorted(merged, key=sort_key)


def reusable_cost(previous: ScanResult | None, subscription_ids: list[str], now: datetime) -> cost.CostData | None:
    """Cost data from a recent previous scan of the same subscriptions, used when Cost Management fails."""
    if previous is None or previous.cost is None or sorted(previous.subscription_ids) != sorted(subscription_ids):
        return None
    if now - previous.completed_at > COST_REUSE_WINDOW:
        return None
    return cost.CostData(summary=previous.cost, by_resource=dict(previous.resource_costs))


async def run_scan(
    subscription_ids: list[str],
    credential: TokenCredential | None = None,
    arm: ArmClient | None = None,
    previous: ScanResult | None = None,
    regions: list[str] | None = None,
    management_group_ids: list[str] | None = None,
) -> ScanResult:
    """Scan the subscriptions, plus every enabled subscription under the management groups; when regions are
    given, keep only resources in them (plus global ones)."""
    management_group_ids = list(management_group_ids or [])
    if not subscription_ids and not management_group_ids:
        raise ValueError("No subscription IDs configured to scan.")
    region_set = {r.strip().lower() for r in regions or [] if r.strip()}
    started_at = datetime.now(timezone.utc)
    owns_client = arm is None
    if arm is None:
        if credential is None:
            from azure.identity import DefaultAzureCredential

            credential = DefaultAzureCredential()
        arm = ArmClient(credential)
    scope_note = ""
    try:
        if management_group_ids:
            by_group, failures = await resolve_management_groups(arm, management_group_ids)
            from_groups = [s for subs in by_group.values() for s in subs]
            subscription_ids = list(dict.fromkeys([s.lower() for s in subscription_ids] + from_groups))
            scope_note = f"{len(set(from_groups))} subscription(s) from management group(s) {', '.join(by_group) or 'none'}."
            if failures:
                scope_note += f" Couldn't resolve: {'; '.join(failures)[:300]}"
            if not subscription_ids:
                raise ValueError(f"The management groups contain no subscriptions the scanner can read. {scope_note}".strip())
        inventory_status, inventory = await _timed("Resource inventory", lambda: collect_inventory(arm, subscription_ids))
        if scope_note:
            inventory_status.notes = " ".join(filter(None, [inventory_status.notes, scope_note]))
        full_inventory = inventory or Inventory()
        inventory = full_inventory.filtered(region_set)
        context = ScanContext(subscription_ids=subscription_ids, resource_types=inventory.resource_types)
        results = await asyncio.gather(
            *(_timed(name, lambda c=collect: c(arm, context)) for name, collect in FINDING_COLLECTORS.items()),
            _timed("Azure Cost Management", lambda: cost.collect(arm, subscription_ids)),
            _timed("Application topology", lambda: topology_collector.collect(
                arm, subscription_ids, full_inventory.locations, region_set, resource_types=full_inventory.resource_types)),
        )
    finally:
        if owns_client:
            await arm.aclose()

    *finding_results, (cost_status, cost_data), (topology_status, topology_output) = results
    outputs = [output for _, output in finding_results if output is not None]
    if topology_output is not None:
        outputs.append(topology_output)
    if cost_data is not None:
        cost_status.notes = f"{cost_data.summary.currency} {cost_data.summary.total:,.2f} over {cost.LOOKBACK_DAYS} days"
        if cost_data.failed:
            cost_status.notes += f". No cost data for {len(cost_data.failed)} subscription(s): {'; '.join(cost_data.failed)[:300]}"
    elif (cost_data := reusable_cost(previous, subscription_ids, started_at)) is not None:
        age = int((started_at - previous.completed_at).total_seconds() // 60)
        cost_status.notes = f"Reused cost data from {previous.scan_id} ({age} minutes old) because the query failed."
    costs = {
        rid: c for rid, c in (cost_data.by_resource if cost_data else {}).items()
        if rid and c >= 0.01 and in_regions(inventory.locations.get(rid, ""), region_set)
    }
    findings = merge_findings(
        outputs, costs, cost_data.summary.currency if cost_data else None, inventory.locations, region_set
    )
    link_related(findings)
    if region_set and cost_data is not None:
        cost_status.notes += " Spend totals cover whole subscriptions; per-resource costs are limited to the selected regions."
    # Keep regions only for resources the scan reports on, so stored scans stay small.
    located = {f.resource_id.lower() for f in findings} | set(costs) | set(inventory.tags)
    completed_at = datetime.now(timezone.utc)
    return ScanResult(
        scan_id=f"scan-{completed_at:%Y%m%d-%H%M%S}",
        started_at=started_at,
        completed_at=completed_at,
        subscription_ids=subscription_ids,
        management_group_ids=management_group_ids,
        regions=sorted(region_set),
        resource_count=sum(inventory.resource_types.values()),
        resource_types=inventory.resource_types,
        resource_groups=inventory.resource_groups,
        region_counts=full_inventory.region_counts(),
        resource_inventory=inventory.counts,
        resource_tags=inventory.tags,
        resource_costs={rid: round(c, 2) for rid, c in costs.items()},
        resource_locations={rid: loc for rid, loc in inventory.locations.items() if rid in located and loc},
        findings=findings,
        collectors=[inventory_status, *(status for status, _ in finding_results), topology_status, cost_status],
        cost=cost_data.summary if cost_data else None,
        topology=(topology_output.stored or {}) if topology_output is not None else {},
    )
