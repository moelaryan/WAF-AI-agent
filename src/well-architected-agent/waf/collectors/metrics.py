"""Utilization from Azure Monitor platform metrics: CPU over the last 14 days for compute resources.

Under-used resources become Cost Optimization findings (downsize or consolidate); saturated ones become
Performance Efficiency findings (scale up or out). The scanner merges these into an Advisor finding on the
same resource and pillar, so Advisor's rightsizing recommendation gains the utilization evidence.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote

from ..arm import ArmClient
from ..models import Finding, Pillar, Severity, Source, make_finding_id, parse_resource_id
from . import CollectorOutput, ScanContext

METRICS_API = "2023-10-01"
LOOKBACK_DAYS = 14
MIN_DAYS = 7  # Skip resources with less history; new resources would look idle.
LOW_AVERAGE, LOW_PEAK = 5.0, 20.0
HIGH_AVERAGE, VERY_HIGH_AVERAGE = 80.0, 90.0
# Downsizing one size or tier usually halves the compute rate; reported as an estimate.
DOWNSIZE_SAVINGS_RATIO = 0.5
MAX_RESOURCES = 300
CONCURRENCY = 8


@dataclass(frozen=True)
class Target:
    key: str
    resource_type: str
    metric: str
    label: str
    query: str
    downsize: str
    scale: str
    learn_more_url: str


TARGETS: tuple[Target, ...] = (
    Target(
        key="vm",
        resource_type="microsoft.compute/virtualmachines",
        metric="Percentage CPU",
        label="Virtual machine",
        query="""
resources
| where type =~ 'microsoft.compute/virtualmachines'
| where tostring(properties.extended.instanceView.powerState.code) =~ 'PowerState/running'
| project id, name, size = tostring(properties.hardwareProfile.vmSize)
""",
        downsize="Resize the VM to a smaller size in the same family, or move it to a burstable B-series size if the load is spiky.",
        scale="Resize the VM to a larger size, or move the workload to a scale set so instances can be added under load.",
        learn_more_url="https://learn.microsoft.com/azure/virtual-machines/sizes/resize-vm",
    ),
    Target(
        key="plan",
        resource_type="microsoft.web/serverfarms",
        metric="CpuPercentage",
        label="App Service plan",
        query="""
resources
| where type =~ 'microsoft.web/serverfarms'
| where tostring(sku.tier) !in~ ('Free', 'Shared', 'Dynamic', 'FlexConsumption', 'ElasticPremium')
| where toint(properties.numberOfSites) > 0
| project id, name, size = tostring(sku.name), instances = toint(sku.capacity)
""",
        downsize="Scale the plan down to a smaller tier or fewer instances, or consolidate apps from other plans onto it.",
        scale="Scale the plan up to a larger tier, or enable autoscale so instances are added under load.",
        learn_more_url="https://learn.microsoft.com/azure/app-service/manage-scale-up",
    ),
    Target(
        key="sqldb",
        resource_type="microsoft.sql/servers/databases",
        metric="cpu_percent",
        label="Azure SQL database",
        query="""
resources
| where type =~ 'microsoft.sql/servers/databases'
| where name != 'master' and kind !contains 'serverless' and isempty(properties.elasticPoolId)
| project id, name, size = tostring(sku.name)
""",
        downsize="Move the database to fewer vCores or a lower DTU tier, or to the serverless tier if it's idle for long periods.",
        scale="Add vCores or move to a higher service tier; check the top CPU queries in Query Performance Insight first.",
        learn_more_url="https://learn.microsoft.com/azure/azure-sql/database/scale-resources",
    ),
)


def metrics_url(resource_id: str, metric: str, end: datetime) -> str:
    start = end - timedelta(days=LOOKBACK_DAYS)
    timespan = f"{start:%Y-%m-%dT%H:%M:%SZ}/{end:%Y-%m-%dT%H:%M:%SZ}"
    return (
        f"{resource_id}/providers/Microsoft.Insights/metrics?api-version={METRICS_API}"
        f"&metricnames={quote(metric)}&timespan={timespan}&interval=P1D&aggregation=Average,Maximum"
    )


def summarize(response: dict[str, Any]) -> dict[str, Any] | None:
    """Daily points -> average of daily averages, highest daily maximum, and the number of days with data."""
    points = [
        point
        for metric in response.get("value") or []
        for series in metric.get("timeseries") or []
        for point in series.get("data") or []
        if point.get("average") is not None
    ]
    if len(points) < MIN_DAYS:
        return None
    averages = [float(p["average"]) for p in points]
    peaks = [float(p["maximum"] if p.get("maximum") is not None else p["average"]) for p in points]
    return {"average": round(sum(averages) / len(averages), 1), "peak": round(max(peaks), 1), "days": len(points)}


def classify(stats: dict[str, Any]) -> tuple[str, Severity] | None:
    if stats["average"] < LOW_AVERAGE and stats["peak"] < LOW_PEAK:
        return "low", Severity.MEDIUM
    if stats["average"] > HIGH_AVERAGE:
        return "high", Severity.HIGH if stats["average"] > VERY_HIGH_AVERAGE else Severity.MEDIUM
    return None


def to_finding(target: Target, row: dict[str, Any], stats: dict[str, Any], level: str, severity: Severity) -> Finding:
    resource_id = str(row.get("id") or "")
    parts = parse_resource_id(resource_id)
    low = level == "low"
    rule_id = f"WAF-UTIL-{target.key.upper()}-{'LOW' if low else 'HIGH'}"
    name = str(row.get("name") or parts["resource_name"])
    evidence: dict[str, Any] = {"utilization": {"metric": target.metric, **stats, "lookback_days": LOOKBACK_DAYS}}
    if row.get("size"):
        evidence["size"] = row["size"]
    if row.get("instances"):
        evidence["instances"] = row["instances"]
    if low:
        evidence["savings_ratio"] = DOWNSIZE_SAVINGS_RATIO
        evidence["savings_basis"] = "Estimate: one size or tier smaller usually halves the compute cost."
    return Finding(
        id=make_finding_id(Source.METRICS, rule_id, resource_id),
        pillar=Pillar.COST if low else Pillar.PERFORMANCE,
        severity=severity,
        source=Source.METRICS,
        title=f"{target.label} is {'underutilized' if low else 'overutilized'}",
        description=f"{target.label} {name}: average CPU {stats['average']}% and peak {stats['peak']}% "
        f"over {stats['days']} days.",
        recommendation=target.downsize if low else target.scale,
        category="Utilization",
        rule_id=rule_id,
        resource_id=resource_id,
        resource_name=name,
        resource_type=parts["resource_type"],
        resource_group=parts["resource_group"],
        subscription_id=parts["subscription_id"],
        learn_more_url=target.learn_more_url,
        evidence=evidence,
    )


async def collect(arm: ArmClient, ctx: ScanContext) -> CollectorOutput:
    targets = [t for t in TARGETS if t.resource_type in ctx.resource_types]
    if not targets:
        return CollectorOutput([], "No virtual machines, App Service plans, or SQL databases to check.")
    inventories = await asyncio.gather(*(arm.resource_graph(t.query, ctx.subscription_ids, max_rows=MAX_RESOURCES) for t in targets))
    work = [(target, row) for target, rows in zip(targets, inventories) for row in rows if row.get("id")]
    skipped = max(len(work) - MAX_RESOURCES, 0)
    work = work[:MAX_RESOURCES]
    end = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    slots = asyncio.Semaphore(CONCURRENCY)

    async def check(target: Target, row: dict[str, Any]) -> Finding | str | None:
        async with slots:
            try:
                response = await arm.get(metrics_url(str(row["id"]), target.metric, end))
            except Exception as exc:  # One resource's metrics failing shouldn't fail the collector.
                return f"{row.get('name')}: {str(exc)[:120]}"
        stats = summarize(response)
        verdict = classify(stats) if stats else None
        return to_finding(target, row, stats, *verdict) if verdict else None

    results = await asyncio.gather(*(check(target, row) for target, row in work))
    findings = [r for r in results if isinstance(r, Finding)]
    errors = [r for r in results if isinstance(r, str)]
    if work and len(errors) == len(work):
        raise RuntimeError(f"Metrics failed for all {len(work)} resources, e.g. {errors[0]}")
    notes = f"Checked CPU for {len(work)} resources over {LOOKBACK_DAYS} days."
    if skipped:
        notes += f" Skipped {skipped} beyond the {MAX_RESOURCES}-resource limit."
    if errors:
        notes += f" {len(errors)} failed, e.g. {errors[0]}"
    return CollectorOutput(findings, notes)
