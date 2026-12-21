"""Utilization from Azure Monitor platform metrics over the last 14 days, in the spirit of rightsizing tools.

Per resource type the collector reads CPU, memory, disk IOPS saturation, network, storage, and throughput
metrics (whichever the type has) in one metrics call. Resources where every load metric is low become Cost
Optimization findings (downsize or consolidate); saturated ones become Performance Efficiency findings
(scale up or out); databases with nearly full storage become Reliability findings. The scanner merges these
into an Advisor finding on the same resource and pillar, so Advisor's recommendation gains the evidence.
"""

from __future__ import annotations

import asyncio
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote

from ..arm import ArmClient, ArmError
from ..models import SEVERITY_RANK, Finding, Pillar, Severity, Source, make_finding_id, parse_resource_id
from . import CollectorOutput, ScanContext

METRICS_API = "2023-10-01"
LOOKBACK_DAYS = 14
MIN_DAYS = 7  # Skip resources with less history; new resources would look idle.
# Underutilized: CPU-like load is low on average and never spikes.
LOW_AVERAGE, LOW_PEAK = 5.0, 20.0
# One size down halves memory, so a 40% peak becomes about 80%, the overutilized threshold.
LOW_MEMORY_PEAK = 40.0
# Autoscale throughput never drops below 10% of its maximum, so a lower peak means the setting is oversized.
LOW_RU_PEAK = 10.0
HIGH_AVERAGE, VERY_HIGH_AVERAGE = 80.0, 90.0
RU_BUSY_PEAK = 90.0  # Normalized RU above this on most days means requests are close to rate limiting.
STORAGE_WARN, STORAGE_CRITICAL = 80.0, 90.0
# Downsizing one size or tier usually halves the compute rate; reported as an estimate.
DOWNSIZE_SAVINGS_RATIO = 0.5
MAX_RESOURCES = 300
CONCURRENCY = 8

CPU, MEMORY, DISK, NETWORK, STORAGE, RU = "cpu", "memory", "disk", "network", "storage", "ru"
LOAD_KINDS = (CPU, MEMORY, RU)  # Metrics that must all be low before a resource counts as underutilized.


@dataclass(frozen=True)
class Metric:
    name: str  # Name in the metrics REST API.
    key: str  # Key under evidence.utilization (the first metric of a target is stored at the top level).
    kind: str
    label: str
    inverted: bool = False  # The metric reports what's free (for example available memory); used = 100 - value.


@dataclass(frozen=True)
class Target:
    key: str
    resource_type: str
    label: str
    query: str
    metrics: tuple[Metric, ...]  # The first metric is required; the rest are used when the resource has them.
    downsize: str
    scale: str
    learn_more_url: str
    disk_scale: str = ""
    grow_storage: str = ""
    storage_title: str = ""
    storage_url: str = ""
    interval: str = "P1D"
    interval_hours: int = 24
    savings_ratio: float | None = DOWNSIZE_SAVINGS_RATIO
    savings_basis: str = "Estimate: one size or tier smaller usually halves the compute cost."


@dataclass(frozen=True)
class Verdict:
    level: str  # "low", "high", or "storage"
    severity: Severity
    reasons: tuple[str, ...]
    kinds: frozenset[str]


VM_METRICS = (
    Metric("Percentage CPU", "cpu", CPU, "CPU"),
    Metric("Available Memory Percentage", "memory_used", MEMORY, "used memory", inverted=True),
    Metric("OS Disk IOPS Consumed Percentage", "os_disk_iops_consumed", DISK, "OS disk IOPS consumed"),
    Metric("Data Disk IOPS Consumed Percentage", "data_disk_iops_consumed", DISK, "data disk IOPS consumed"),
    Metric("Network In Total", "network_in_gb_per_day", NETWORK, "network in"),
    Metric("Network Out Total", "network_out_gb_per_day", NETWORK, "network out"),
)
VM_DISK_SCALE = (
    "Move the busiest disks to a higher performance tier or Premium SSD v2 with more provisioned IOPS, "
    "or enable on-demand bursting; check that the VM size's own IOPS limit isn't the bottleneck."
)
DB_STORAGE_GROW = "Turn on storage auto-grow or increase the storage size; when storage is full the server becomes read-only."

TARGETS: tuple[Target, ...] = (
    Target(
        key="vm",
        resource_type="microsoft.compute/virtualmachines",
        label="Virtual machine",
        query="""
resources
| where type =~ 'microsoft.compute/virtualmachines'
| where tostring(properties.extended.instanceView.powerState.code) =~ 'PowerState/running'
| project id, name, size = tostring(properties.hardwareProfile.vmSize)
""",
        metrics=VM_METRICS,
        downsize="Resize the VM to a smaller size in the same family, or move it to a burstable B-series size if the load is spiky.",
        scale="Resize the VM to a larger size, or move the workload to a scale set so instances can be added under load.",
        disk_scale=VM_DISK_SCALE,
        learn_more_url="https://learn.microsoft.com/azure/virtual-machines/sizes/resize-vm",
    ),
    Target(
        key="vmss",
        resource_type="microsoft.compute/virtualmachinescalesets",
        label="Virtual machine scale set",
        # Flexible scale sets report metrics per VM (covered above); AKS node pools are covered by the cluster.
        query="""
resources
| where type =~ 'microsoft.compute/virtualmachinescalesets'
| where tostring(properties.orchestrationMode) !~ 'Flexible' and toint(sku.capacity) > 0
| where isempty(tags['aks-managed-poolName'])
| project id, name, size = tostring(sku.name), instances = toint(sku.capacity)
""",
        metrics=VM_METRICS,
        downsize="Move the scale set to a smaller VM size, or lower the instance count and autoscale minimum.",
        scale="Enable or tune autoscale so instances are added under load, or move to a larger VM size.",
        disk_scale=VM_DISK_SCALE,
        learn_more_url="https://learn.microsoft.com/azure/virtual-machine-scale-sets/virtual-machine-scale-sets-autoscale-overview",
    ),
    Target(
        key="plan",
        resource_type="microsoft.web/serverfarms",
        label="App Service plan",
        query="""
resources
| where type =~ 'microsoft.web/serverfarms'
| where tostring(sku.tier) !in~ ('Free', 'Shared', 'Dynamic', 'FlexConsumption', 'ElasticPremium')
| where toint(properties.numberOfSites) > 0
| project id, name, size = tostring(sku.name), instances = toint(sku.capacity)
""",
        metrics=(
            Metric("CpuPercentage", "cpu", CPU, "CPU"),
            Metric("MemoryPercentage", "memory_used", MEMORY, "used memory"),
        ),
        downsize="Scale the plan down to a smaller tier or fewer instances, or consolidate apps from other plans onto it.",
        scale="Scale the plan up to a larger tier, or enable autoscale so instances are added under load.",
        learn_more_url="https://learn.microsoft.com/azure/app-service/manage-scale-up",
    ),
    Target(
        key="sqldb",
        resource_type="microsoft.sql/servers/databases",
        label="Azure SQL database",
        query="""
resources
| where type =~ 'microsoft.sql/servers/databases'
| where name != 'master' and kind !contains 'serverless' and isempty(properties.elasticPoolId)
| project id, name, size = tostring(sku.name)
""",
        # Memory is left out: the engine keeps its buffer pool full by design, so high memory isn't pressure.
        metrics=(
            Metric("cpu_percent", "cpu", CPU, "CPU"),
            Metric("storage_percent", "storage_used", STORAGE, "data storage used"),
        ),
        downsize="Move the database to fewer vCores or a lower DTU tier, or to the serverless tier if it's idle for long periods.",
        scale="Add vCores or move to a higher service tier; check the top CPU queries in Query Performance Insight first.",
        grow_storage="Raise the database's max size (moving to a larger tier if needed) or archive old data; "
        "when the max size is reached, inserts and updates fail.",
        storage_title="Azure SQL database storage is nearly full; resize the max size",
        storage_url="https://learn.microsoft.com/azure/azure-sql/database/file-space-manage",
        learn_more_url="https://learn.microsoft.com/azure/azure-sql/database/scale-resources",
    ),
    Target(
        key="pg",
        resource_type="microsoft.dbforpostgresql/flexibleservers",
        label="PostgreSQL flexible server",
        query="""
resources
| where type =~ 'microsoft.dbforpostgresql/flexibleservers'
| where tostring(properties.state) =~ 'Ready'
| project id, name, size = tostring(sku.name), auto_grow = tostring(properties.storage.autoGrow)
""",
        metrics=(
            Metric("cpu_percent", "cpu", CPU, "CPU"),
            Metric("memory_percent", "memory_used", MEMORY, "used memory"),
            Metric("disk_iops_consumed_percentage", "disk_iops_consumed", DISK, "disk IOPS consumed"),
            Metric("storage_percent", "storage_used", STORAGE, "storage used"),
        ),
        downsize="Move the server to fewer vCores or a smaller compute size, or to the Burstable tier if the load is light and spiky.",
        scale="Move the server to more vCores or a memory-optimized size; check slow queries in Query Store first.",
        disk_scale="Raise the provisioned IOPS (a larger disk tier or Premium SSD v2), and check for missing indexes.",
        grow_storage=DB_STORAGE_GROW,
        storage_title="PostgreSQL flexible server storage is nearly full and auto-grow is off",
        storage_url="https://learn.microsoft.com/azure/postgresql/flexible-server/concepts-storage",
        learn_more_url="https://learn.microsoft.com/azure/postgresql/flexible-server/concepts-compute",
    ),
    Target(
        key="mysql",
        resource_type="microsoft.dbformysql/flexibleservers",
        label="MySQL flexible server",
        query="""
resources
| where type =~ 'microsoft.dbformysql/flexibleservers'
| where tostring(properties.state) =~ 'Ready'
| project id, name, size = tostring(sku.name), auto_grow = tostring(properties.storage.autoGrow)
""",
        metrics=(
            Metric("cpu_percent", "cpu", CPU, "CPU"),
            Metric("memory_percent", "memory_used", MEMORY, "used memory"),
            Metric("io_consumption_percent", "disk_iops_consumed", DISK, "storage IO consumed"),
            Metric("storage_percent", "storage_used", STORAGE, "storage used"),
        ),
        downsize="Move the server to fewer vCores or a smaller compute size, or to the Burstable tier if the load is light and spiky.",
        scale="Move the server to more vCores or a memory-optimized size; check the slow query log first.",
        disk_scale="Turn on autoscale IOPS or raise the pre-provisioned IOPS, and check for missing indexes.",
        grow_storage=DB_STORAGE_GROW,
        storage_title="MySQL flexible server storage is nearly full and auto-grow is off",
        storage_url="https://learn.microsoft.com/azure/mysql/flexible-server/concepts-service-tiers-storage",
        learn_more_url="https://learn.microsoft.com/azure/mysql/flexible-server/concepts-service-tiers-storage",
    ),
    Target(
        key="redis",
        resource_type="microsoft.cache/redis",
        label="Azure Cache for Redis",
        query="""
resources
| where type =~ 'microsoft.cache/redis'
| where tostring(properties.provisioningState) =~ 'Succeeded'
| project id, name, size = strcat(tostring(sku.name), ' ', tostring(sku.family), tostring(sku.capacity))
""",
        metrics=(
            Metric("serverLoad", "server_load", CPU, "server load"),
            Metric("usedmemorypercentage", "memory_used", MEMORY, "used memory"),
        ),
        downsize="Move the cache to a smaller size, or fewer shards if it's clustered.",
        scale="Move the cache to a larger size or a higher tier, or add shards; check for expensive commands and large keys.",
        learn_more_url="https://learn.microsoft.com/azure/azure-cache-for-redis/cache-how-to-scale",
    ),
    Target(
        key="amr",
        resource_type="microsoft.cache/redisenterprise",
        label="Azure Managed Redis",
        query="""
resources
| where type =~ 'microsoft.cache/redisenterprise'
| where tostring(properties.provisioningState) =~ 'Succeeded'
| project id, name, size = tostring(sku.name)
""",
        metrics=(
            Metric("serverLoad", "server_load", CPU, "server load"),
            Metric("usedmemorypercentage", "memory_used", MEMORY, "used memory"),
        ),
        downsize="Move the cache to a smaller size in the same tier, or to a tier with less memory per vCPU.",
        scale="Move the cache to a larger size or a compute-optimized tier; check for expensive commands and large keys.",
        learn_more_url="https://learn.microsoft.com/azure/redis/how-to-scale",
    ),
    Target(
        key="cosmos",
        resource_type="microsoft.documentdb/databaseaccounts",
        label="Azure Cosmos DB account",
        # Serverless accounts bill per request, so there's no provisioned throughput to lower.
        query="""
resources
| where type =~ 'microsoft.documentdb/databaseaccounts'
| where tostring(properties.capacityMode) !~ 'Serverless' and tostring(properties.capabilities) !contains 'EnableServerless'
| project id, name
""",
        metrics=(Metric("NormalizedRUConsumption", "normalized_ru", RU, "normalized RU consumption"),),
        downsize="Lower the provisioned throughput or the autoscale maximum on the databases and containers toward the "
        "observed peak, or move intermittent workloads to serverless.",
        scale="Raise the throughput or autoscale maximum on the busy containers, and check that the partition key "
        "spreads load evenly; one hot partition can reach 100% while the others are idle.",
        learn_more_url="https://learn.microsoft.com/azure/cosmos-db/monitor-normalized-request-units",
        savings_ratio=None,
        savings_basis="Depends on the throughput setting: the saving is the RU/s you remove from the provisioned "
        "or autoscale maximum.",
    ),
    Target(
        key="aks",
        resource_type="microsoft.containerservice/managedclusters",
        label="AKS cluster",
        query="""
resources
| where type =~ 'microsoft.containerservice/managedclusters'
| where tostring(properties.powerState.code) =~ 'Running'
| mv-expand pool = properties.agentPoolProfiles
| summarize instances = sum(toint(pool['count'])) by id, name
""",
        metrics=(
            Metric("node_cpu_usage_percentage", "cpu", CPU, "node CPU"),
            Metric("node_memory_working_set_percentage", "memory_used", MEMORY, "node memory working set"),
        ),
        downsize="Enable the cluster autoscaler or lower the node count, or move node pools to a smaller VM size.",
        scale="Enable the cluster autoscaler or add nodes, or move node pools to a larger VM size; check pod requests and limits.",
        learn_more_url="https://learn.microsoft.com/azure/aks/cluster-autoscaler",
        interval="PT12H",  # The node metrics don't offer a daily grain.
        interval_hours=12,
        savings_basis="Estimate: one node size smaller or half the nodes usually halves the node cost.",
    ),
)


def aggregations(metrics: tuple[Metric, ...]) -> str:
    names = ["Average", "Maximum"]
    if any(m.inverted for m in metrics):
        names.append("Minimum")
    if any(m.kind == NETWORK for m in metrics):
        names.append("Total")
    return ",".join(names)


def metrics_url(resource_id: str, metrics: tuple[Metric, ...], end: datetime, interval: str = "P1D") -> str:
    start = end - timedelta(days=LOOKBACK_DAYS)
    timespan = f"{start:%Y-%m-%dT%H:%M:%SZ}/{end:%Y-%m-%dT%H:%M:%SZ}"
    names = ",".join(quote(m.name) for m in metrics)
    return (
        f"{resource_id}/providers/Microsoft.Insights/metrics?api-version={METRICS_API}"
        f"&metricnames={names}&timespan={timespan}&interval={interval}&aggregation={aggregations(metrics)}"
    )


def summarize_metric(metric: Metric, data: list[dict[str, Any]], interval_hours: int = 24) -> dict[str, Any] | None:
    """Points -> average, peak, and days with data; None with less than MIN_DAYS of history."""
    if metric.kind == NETWORK:
        totals = [float(p["total"]) for p in data if p.get("total") is not None]
        if len(totals) * interval_hours / 24 < MIN_DAYS:
            return None
        per_day = [t * 24 / interval_hours / 1e9 for t in totals]
        return {"average": round(sum(per_day) / len(per_day), 2), "peak": round(max(per_day), 2)}
    points = [p for p in data if p.get("average") is not None]
    days = int(len(points) * interval_hours / 24)
    if days < MIN_DAYS:
        return None
    averages = [float(p["average"]) for p in points]
    if metric.inverted:
        average = 100 - sum(averages) / len(averages)
        peaks = [100 - float(p["minimum"] if p.get("minimum") is not None else p["average"]) for p in points]
    else:
        average = sum(averages) / len(averages)
        peaks = [float(p["maximum"] if p.get("maximum") is not None else p["average"]) for p in points]
    stats: dict[str, Any] = {"average": round(average, 1), "peak": round(max(peaks), 1), "days": days}
    if metric.kind == STORAGE:
        stats["latest"] = round(peaks[-1], 1)
    if metric.kind == RU:
        stats["days_peak_over_90"] = sum(1 for value in peaks if value > RU_BUSY_PEAK)
    return stats


def summarize(response: dict[str, Any], target: Target) -> dict[str, Any] | None:
    """Metrics response -> evidence.utilization, or None when the required (first) metric lacks history."""
    by_name: dict[str, list[dict[str, Any]]] = {}
    for item in response.get("value") or []:
        name = str((item.get("name") or {}).get("value") or "").lower()
        by_name[name] = [point for series in item.get("timeseries") or [] for point in series.get("data") or []]
    primary, *others = target.metrics
    stats = summarize_metric(primary, by_name.get(primary.name.lower(), []), target.interval_hours)
    if stats is None:
        return None
    utilization: dict[str, Any] = {"metric": primary.name, **stats, "lookback_days": LOOKBACK_DAYS}
    for metric in others:
        if (extra := summarize_metric(metric, by_name.get(metric.name.lower(), []), target.interval_hours)) is not None:
            utilization[metric.key] = extra
    return utilization


def metric_stats(target: Target, utilization: dict[str, Any]) -> list[tuple[Metric, dict[str, Any]]]:
    primary, *others = target.metrics
    found = [(primary, utilization)]
    return found + [(m, utilization[m.key]) for m in others if isinstance(utilization.get(m.key), dict)]


def _describe(metric: Metric, stats: dict[str, Any]) -> str:
    return f"{metric.label} average {stats['average']}% and peak {stats['peak']}%"


def _is_low(metric: Metric, stats: dict[str, Any]) -> bool:
    if metric.kind == CPU:
        return stats["average"] < LOW_AVERAGE and stats["peak"] < LOW_PEAK
    if metric.kind == MEMORY:
        return stats["peak"] < LOW_MEMORY_PEAK
    return stats["peak"] < LOW_RU_PEAK


def classify(target: Target, utilization: dict[str, Any], auto_grow: bool = False) -> list[Verdict]:
    """Deterministic verdicts: saturated (high), nearly full storage, and underutilized (low) when nothing is saturated."""
    stats = metric_stats(target, utilization)
    verdicts: list[Verdict] = []

    high: list[tuple[Metric, str, Severity]] = []
    for metric, values in stats:
        if metric.kind in (CPU, MEMORY, DISK) and values["average"] > HIGH_AVERAGE:
            severity = Severity.HIGH if values["average"] > VERY_HIGH_AVERAGE else Severity.MEDIUM
            high.append((metric, _describe(metric, values), severity))
        elif metric.kind == RU and values["days_peak_over_90"] > values["days"] / 2:
            reason = f"{metric.label} peaked above {RU_BUSY_PEAK:g}% on {values['days_peak_over_90']} of {values['days']} days"
            high.append((metric, reason, Severity.MEDIUM))
    if high:
        severity = max((s for _, _, s in high), key=SEVERITY_RANK.__getitem__)
        verdicts.append(Verdict("high", severity, tuple(r for _, r, _ in high), frozenset(m.kind for m, _, _ in high)))

    for metric, values in stats:
        if metric.kind == STORAGE and not auto_grow and values["latest"] > STORAGE_WARN:
            severity = Severity.HIGH if values["latest"] > STORAGE_CRITICAL else Severity.MEDIUM
            reason = f"{metric.label} {values['latest']}% on the latest day (peak {values['peak']}%)"
            verdicts.append(Verdict("storage", severity, (reason,), frozenset({STORAGE})))

    load = [(m, v) for m, v in stats if m.kind in LOAD_KINDS]
    if not high and load and all(_is_low(m, v) for m, v in load):
        reasons = tuple(_describe(m, v) for m, v in load)
        verdicts.append(Verdict("low", Severity.MEDIUM, reasons, frozenset(m.kind for m, _ in load)))
    return verdicts


LEVELS = {
    "low": ("LOW", Pillar.COST, "is underutilized"),
    "high": ("HIGH", Pillar.PERFORMANCE, "is overutilized"),
    "storage": ("STORAGE", Pillar.RELIABILITY, ""),
}


def _recommendation(target: Target, verdict: Verdict) -> str:
    if verdict.level == "low":
        return target.downsize
    if verdict.level == "storage":
        return target.grow_storage
    parts = []
    if verdict.kinds & {CPU, MEMORY, RU}:
        parts.append(target.scale)
    if DISK in verdict.kinds and target.disk_scale:
        parts.append(target.disk_scale)
    return " ".join(parts) or target.scale


def to_finding(target: Target, row: dict[str, Any], utilization: dict[str, Any], verdict: Verdict) -> Finding:
    resource_id = str(row.get("id") or "")
    parts = parse_resource_id(resource_id)
    suffix, pillar, phrase = LEVELS[verdict.level]
    rule_id = f"WAF-UTIL-{target.key.upper()}-{suffix}"
    name = str(row.get("name") or parts["resource_name"])
    evidence: dict[str, Any] = {"utilization": utilization}
    for key in ("size", "instances"):
        if row.get(key):
            evidence[key] = row[key]
    if row.get("auto_grow"):
        evidence["storage_auto_grow"] = row["auto_grow"]
    if verdict.level == "low":
        if target.savings_ratio:
            evidence["savings_ratio"] = target.savings_ratio
        evidence["savings_basis"] = target.savings_basis
    storage = verdict.level == "storage"
    return Finding(
        id=make_finding_id(Source.METRICS, rule_id, resource_id),
        pillar=pillar,
        severity=verdict.severity,
        source=Source.METRICS,
        title=target.storage_title if storage else f"{target.label} {phrase}",
        description=f"{target.label} {name}: {'; '.join(verdict.reasons)} over {utilization['days']} days.",
        recommendation=_recommendation(target, verdict),
        category="Utilization",
        rule_id=rule_id,
        resource_id=resource_id,
        resource_name=name,
        resource_type=parts["resource_type"],
        resource_group=parts["resource_group"],
        subscription_id=parts["subscription_id"],
        learn_more_url=(target.storage_url if storage else "") or target.learn_more_url,
        evidence=evidence,
    )


def interleave(groups: list[tuple[Target, list[dict[str, Any]]]]) -> list[tuple[Target, dict[str, Any]]]:
    """Round-robin across resource types so one type can't take the whole resource limit."""
    work: list[tuple[Target, dict[str, Any]]] = []
    for index in range(max((len(rows) for _, rows in groups), default=0)):
        work.extend((target, rows[index]) for target, rows in groups if index < len(rows))
    return work


async def collect(arm: ArmClient, ctx: ScanContext) -> CollectorOutput:
    targets = [t for t in TARGETS if t.resource_type in ctx.resource_types]
    if not targets:
        return CollectorOutput([], "No VMs, scale sets, App Service plans, databases, caches, Cosmos DB accounts, or AKS clusters to check.")
    inventories = await asyncio.gather(*(arm.resource_graph(t.query, ctx.subscription_ids, max_rows=MAX_RESOURCES) for t in targets))
    groups = [(target, [row for row in rows if row.get("id")]) for target, rows in zip(targets, inventories)]
    work = interleave(groups)
    skipped = max(len(work) - MAX_RESOURCES, 0)
    work = work[:MAX_RESOURCES]
    end = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    slots = asyncio.Semaphore(CONCURRENCY)
    reduced: list[str] = []
    no_history: list[str] = []

    async def fetch(target: Target, resource_id: str) -> dict[str, Any]:
        try:
            return await arm.get(metrics_url(resource_id, target.metrics, end, target.interval))
        except ArmError as exc:
            # 400 means one of the optional metrics isn't defined for this resource; keep the required one.
            if exc.status_code != 400 or len(target.metrics) == 1:
                raise
            reduced.append(resource_id)
            return await arm.get(metrics_url(resource_id, target.metrics[:1], end, target.interval))

    async def check(target: Target, row: dict[str, Any]) -> list[Finding] | str:
        async with slots:
            try:
                response = await fetch(target, str(row["id"]))
            except Exception as exc:  # One resource's metrics failing shouldn't fail the collector.
                return f"{row.get('name')}: {str(exc)[:120]}"
        utilization = summarize(response, target)
        if utilization is None:
            no_history.append(str(row["id"]))
            return []
        auto_grow = str(row.get("auto_grow") or "").lower() == "enabled"
        return [to_finding(target, row, utilization, verdict) for verdict in classify(target, utilization, auto_grow)]

    results = await asyncio.gather(*(check(target, row) for target, row in work))
    findings = [f for r in results if isinstance(r, list) for f in r]
    errors = [r for r in results if isinstance(r, str)]
    if work and len(errors) == len(work):
        raise RuntimeError(f"Metrics failed for all {len(work)} resources, e.g. {errors[0]}")
    counts = Counter(target.label for target, _ in work)
    checked = ", ".join(f"{count} {label}" for label, count in counts.items()) or "no resources"
    notes = (
        f"Checked CPU, memory, disk, network, storage, and throughput metrics (as available) over {LOOKBACK_DAYS} days "
        f"for {len(work)} resources ({checked})."
    )
    if skipped:
        notes += f" Skipped {skipped} beyond the {MAX_RESOURCES}-resource limit."
    if no_history:
        notes += f" {len(no_history)} had less than {MIN_DAYS} days of data."
    if reduced:
        notes += f" {len(reduced)} didn't support every metric, so only the primary metric was read."
    if errors:
        notes += f" {len(errors)} failed, e.g. {errors[0]}"
    return CollectorOutput(findings, notes)
