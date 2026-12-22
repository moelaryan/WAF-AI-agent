"""Utilization from Azure Monitor platform metrics over the last 14 days, in the spirit of rightsizing tools.

Per resource type the collector reads CPU, memory, disk IOPS saturation, service-tier limits (SQL log IO and
workers), network, storage, throughput, and response time metrics (whichever the type has) in one metrics call.
Resources where every load metric is low become Cost Optimization findings (downsize or consolidate); saturated
or slow ones become Performance Efficiency findings (scale up or out); databases with nearly full storage become
Reliability findings.

Request-rate checks compare failed requests with all requests per day: throttling (HTTP 429) on Cosmos DB, Storage,
Key Vault, Service Bus, Event Hubs, and Azure OpenAI becomes a Performance Efficiency finding, and HTTP 5xx on App
Service apps a Reliability finding. When the failures are a dimension value of the request metric (status code,
response type), they're read in a second call split by that dimension; other resources take one call.

The scanner merges Cost and Performance findings into an Advisor finding on the same resource and pillar, so
Advisor's recommendation gains the evidence.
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
# Average App Service response time (seconds) above this on most days is slow; High when the overall average is very slow.
SLOW_RESPONSE_S, VERY_SLOW_RESPONSE_S = 1.0, 3.0
# Throttling (HTTP 429) and server errors (HTTP 5xx) are judged per day: a day counts when at least FAILED_SHARE% of
# its requests failed that way and at least FAILED_DAY_MIN did (so 1 failure in 20 requests doesn't count).
# FAILED_DAYS such days make a finding, High when FAILED_HIGH_SHARE% of all requests in the period failed.
FAILED_SHARE, FAILED_DAY_MIN, FAILED_DAYS, FAILED_HIGH_SHARE = 1.0, 10, 3, 5.0
# Cosmos DB SDKs retry 429s, and 1-5% throttled requests is healthy when provisioned RU/s are fully used.
COSMOS_THROTTLE_SHARE, COSMOS_THROTTLE_HIGH_SHARE = 5.0, 10.0
SPLIT_TOP = 100  # Dimension values (status codes, response types) returned by a split metrics call.
# Downsizing one size or tier usually halves the compute rate; reported as an estimate.
DOWNSIZE_SAVINGS_RATIO = 0.5
MAX_RESOURCES = 300
CONCURRENCY = 8

CPU, MEMORY, DISK, NETWORK, STORAGE, RU = "cpu", "memory", "disk", "network", "storage", "ru"
LIMIT = "limit"  # Service-tier limits such as SQL log IO and workers: saturation only, never a reason to downsize.
LATENCY = "latency"  # Seconds.
COUNT = "count"  # Request counters read with the Total aggregation for request-rate checks.
LOAD_KINDS = (CPU, MEMORY, RU)  # Metrics that must all be low before a resource counts as underutilized.


@dataclass(frozen=True)
class Metric:
    name: str  # Name in the metrics REST API.
    key: str  # Key under evidence.utilization (the first metric of a target is stored at the top level).
    kind: str
    label: str
    inverted: bool = False  # The metric reports what's free (for example available memory); used = 100 - value.
    when: str = ""  # Read only for inventory rows where this column is true (for example DTU-based databases).


@dataclass(frozen=True)
class Ratio:
    """Share of a resource's requests that failed a given way (throttled, server errors), judged per day."""

    key: str  # Key of the failed count under evidence.utilization.
    suffix: str  # Rule ID suffix.
    total: str  # Metric that counts every request.
    title: str
    recommendation: str
    learn_more_url: str
    failed: str = ""  # Metric that counts the failed requests, when the service has one (read in the main call)...
    dimension: str = ""  # ...otherwise `total` is split by this dimension in a second call,
    values: tuple[str, ...] = ()  # and the series with one of these dimension values are the failed requests.
    aggregation: str = "Total"
    label: str = "throttled"
    check: str = "throttled requests"  # Named in the collector notes.
    pillar: Pillar = Pillar.PERFORMANCE
    share: float = FAILED_SHARE
    high_share: float = FAILED_HIGH_SHARE


@dataclass(frozen=True)
class Target:
    key: str
    resource_type: str
    label: str
    query: str
    # The first metric is required; the rest are used when the resource has them. Empty for request-rate-only targets.
    metrics: tuple[Metric, ...]
    downsize: str
    scale: str
    learn_more_url: str
    disk_scale: str = ""
    limit_scale: str = ""
    grow_storage: str = ""
    storage_title: str = ""
    storage_url: str = ""
    interval: str = "P1D"
    interval_hours: int = 24
    savings_ratio: float | None = DOWNSIZE_SAVINGS_RATIO
    savings_basis: str = "Estimate: one size or tier smaller usually halves the compute cost."
    ratio: Ratio | None = None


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
| project id, name, size = tostring(sku.name), dtu = tostring(sku.tier) in~ ('Basic', 'Standard', 'Premium')
""",
        # Memory is left out: the engine keeps its buffer pool full by design, so high memory isn't pressure.
        metrics=(
            Metric("cpu_percent", "cpu", CPU, "CPU"),
            Metric("dtu_consumption_percent", "dtu", CPU, "DTU", when="dtu"),
            Metric("log_write_percent", "log_write", LIMIT, "log IO"),
            Metric("workers_percent", "workers", LIMIT, "workers"),
            Metric("storage_percent", "storage_used", STORAGE, "data storage used"),
        ),
        downsize="Move the database to fewer vCores or a lower DTU tier, or to the serverless tier if it's idle for long periods.",
        scale="Add vCores or move to a higher service tier; check the top CPU queries in Query Performance Insight first.",
        limit_scale="Log IO and worker limits grow with the service tier: move to a higher tier or more vCores, batch "
        "small writes into fewer transactions, and shorten long-running or blocked queries that hold workers.",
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
        # Serverless accounts bill per request, so there's no provisioned throughput to judge; only throttling is checked.
        query="""
resources
| where type =~ 'microsoft.documentdb/databaseaccounts'
| extend provisioned = tostring(properties.capacityMode) !~ 'Serverless' and tostring(properties.capabilities) !contains 'EnableServerless'
| project id, name, provisioned
""",
        metrics=(Metric("NormalizedRUConsumption", "normalized_ru", RU, "normalized RU consumption", when="provisioned"),),
        downsize="Lower the provisioned throughput or the autoscale maximum on the databases and containers toward the "
        "observed peak, or move intermittent workloads to serverless.",
        scale="Raise the throughput or autoscale maximum on the busy containers, and check that the partition key "
        "spreads load evenly; one hot partition can reach 100% while the others are idle.",
        learn_more_url="https://learn.microsoft.com/azure/cosmos-db/monitor-normalized-request-units",
        savings_ratio=None,
        savings_basis="Depends on the throughput setting: the saving is the RU/s you remove from the provisioned "
        "or autoscale maximum.",
        ratio=Ratio(
            key="throttled",
            suffix="THROTTLED",
            total="TotalRequests",
            dimension="StatusCode",
            values=("429",),
            aggregation="Count",
            share=COSMOS_THROTTLE_SHARE,
            high_share=COSMOS_THROTTLE_HIGH_SHARE,
            title="Azure Cosmos DB account is throttling requests (HTTP 429)",
            recommendation="Requests are exceeding the provisioned RU/s (or a serverless container's limit). Raise the "
            "throughput or autoscale maximum on the throttled containers, check that the partition key spreads load "
            "evenly (one hot partition throttles while the others are idle), and consider burst capacity or "
            "priority-based execution.",
            learn_more_url="https://learn.microsoft.com/azure/cosmos-db/nosql/troubleshoot-request-rate-too-large",
        ),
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
    Target(
        key="webapp",
        resource_type="microsoft.web/sites",
        label="App Service app",
        # Function and Logic Apps don't all publish the HTTP metrics, and consumption plans scale on their own.
        query="""
resources
| where type =~ 'microsoft.web/sites'
| where tostring(properties.state) =~ 'Running' and kind !contains 'functionapp' and kind !contains 'workflowapp'
| where tostring(properties.sku) !in~ ('Dynamic', 'FlexConsumption')
| project id, name, size = tostring(properties.sku)
""",
        metrics=(Metric("HttpResponseTime", "response_time_s", LATENCY, "response time"),),
        downsize="",
        scale="Find the slow operations in Application Insights (dependencies, database queries, external calls) and "
        "fix them first; turn on Always On to avoid cold starts, add caching, and scale the plan up or out if its CPU "
        "or memory is also high.",
        learn_more_url="https://learn.microsoft.com/azure/app-service/web-sites-monitor",
        ratio=Ratio(
            key="server_errors",
            suffix="5XX",
            total="Requests",
            failed="Http5xx",
            label="server errors (HTTP 5xx)",
            check="HTTP 5xx responses",
            pillar=Pillar.RELIABILITY,
            title="App Service app returns HTTP 5xx server errors",
            recommendation="Find the failing requests and exceptions in Application Insights or Diagnose and solve "
            "problems. Enable Health check so unhealthy instances are replaced, configure auto-heal for recurring "
            "failures, run at least two instances, and retry transient dependency failures with backoff.",
            learn_more_url="https://learn.microsoft.com/azure/app-service/monitor-instances-health-check",
        ),
    ),
    Target(
        key="storage",
        resource_type="microsoft.storage/storageaccounts",
        label="Storage account",
        query="""
resources
| where type =~ 'microsoft.storage/storageaccounts'
| project id, name, size = tostring(sku.name)
""",
        metrics=(),
        downsize="",
        scale="",
        learn_more_url="https://learn.microsoft.com/azure/storage/common/scalability-targets-standard-account",
        ratio=Ratio(
            key="throttled",
            suffix="THROTTLED",
            total="Transactions",
            dimension="ResponseType",
            values=("ClientThrottlingError", "ServerBusyError"),
            title="Storage account is throttling requests",
            recommendation="Requests are exceeding the account's or a partition's scalability targets. Spread load "
            "across partitions (avoid sequential blob and row key names) and across accounts, retry with exponential "
            "backoff, move hot data to a premium account, and request higher ingress or egress limits if the account "
            "target is the bottleneck.",
            learn_more_url="https://learn.microsoft.com/azure/storage/blobs/storage-performance-checklist",
        ),
    ),
    Target(
        key="keyvault",
        resource_type="microsoft.keyvault/vaults",
        label="Key Vault",
        query="""
resources
| where type =~ 'microsoft.keyvault/vaults'
| project id, name, size = tostring(properties.sku.name)
""",
        metrics=(),
        downsize="",
        scale="",
        learn_more_url="https://learn.microsoft.com/azure/key-vault/general/service-limits",
        ratio=Ratio(
            key="throttled",
            suffix="THROTTLED",
            total="ServiceApiResult",
            dimension="StatusCode",
            values=("429",),
            aggregation="Count",
            title="Key Vault is throttling requests (HTTP 429)",
            recommendation="Key Vault limits transactions per vault every 10 seconds. Cache secrets, keys, and "
            "certificates in the application instead of reading them on every request, reuse clients, retry with "
            "exponential backoff, and spread load across vaults per application and region if needed.",
            learn_more_url="https://learn.microsoft.com/azure/key-vault/general/overview-throttling",
        ),
    ),
    Target(
        key="servicebus",
        resource_type="microsoft.servicebus/namespaces",
        label="Service Bus namespace",
        query="""
resources
| where type =~ 'microsoft.servicebus/namespaces'
| project id, name, size = tostring(sku.name)
""",
        metrics=(),
        downsize="",
        scale="",
        learn_more_url="https://learn.microsoft.com/azure/service-bus-messaging/service-bus-throttling",
        ratio=Ratio(
            key="throttled",
            suffix="THROTTLED",
            total="IncomingRequests",
            failed="ThrottledRequests",
            title="Service Bus namespace is throttling requests",
            recommendation="Standard namespaces share capacity and throttle when credits run out. Move busy namespaces "
            "to Premium and add messaging units (or scale them automatically), batch sends and receives, and spread "
            "load across namespaces.",
            learn_more_url="https://learn.microsoft.com/azure/service-bus-messaging/service-bus-throttling",
        ),
    ),
    Target(
        key="eventhubs",
        resource_type="microsoft.eventhub/namespaces",
        label="Event Hubs namespace",
        query="""
resources
| where type =~ 'microsoft.eventhub/namespaces'
| project id, name, size = tostring(sku.name), instances = toint(sku.capacity)
""",
        metrics=(),
        downsize="",
        scale="",
        learn_more_url="https://learn.microsoft.com/azure/event-hubs/event-hubs-scalability",
        ratio=Ratio(
            key="throttled",
            suffix="THROTTLED",
            total="IncomingRequests",
            failed="ThrottledRequests",
            title="Event Hubs namespace is throttling requests",
            recommendation="Traffic is exceeding the namespace's capacity. Raise throughput units or enable auto-inflate "
            "(Standard), add processing units (Premium) or capacity units (Dedicated), and spread events across "
            "partitions.",
            learn_more_url="https://learn.microsoft.com/azure/event-hubs/event-hubs-auto-inflate",
        ),
    ),
    Target(
        key="openai",
        resource_type="microsoft.cognitiveservices/accounts",
        label="Azure OpenAI account",
        query="""
resources
| where type =~ 'microsoft.cognitiveservices/accounts' and kind in~ ('OpenAI', 'AIServices')
| project id, name, size = tostring(sku.name)
""",
        metrics=(),
        downsize="",
        scale="",
        learn_more_url="https://learn.microsoft.com/azure/ai-foundry/openai/quotas-limits",
        ratio=Ratio(
            key="throttled",
            suffix="THROTTLED",
            total="AzureOpenAIRequests",
            dimension="StatusCode",
            values=("429",),
            title="Azure OpenAI account is throttling requests (HTTP 429)",
            recommendation="Deployments are hitting their tokens-per-minute or requests-per-minute quota. Raise the "
            "deployment's quota, use a Global or Data Zone deployment, move steady load to provisioned throughput, "
            "spread load across deployments or regions behind an AI gateway, and retry after the retry-after interval.",
            learn_more_url="https://learn.microsoft.com/azure/ai-foundry/openai/how-to/quota",
        ),
    ),
)


def aggregations(metrics: tuple[Metric, ...]) -> str:
    names = ["Average", "Maximum"]
    if any(m.inverted for m in metrics):
        names.append("Minimum")
    if any(m.kind in (NETWORK, COUNT) for m in metrics):
        names.append("Total")
    return ",".join(names)


def _timespan(end: datetime) -> str:
    start = end - timedelta(days=LOOKBACK_DAYS)
    return f"{start:%Y-%m-%dT%H:%M:%SZ}/{end:%Y-%m-%dT%H:%M:%SZ}"


def metrics_url(resource_id: str, metrics: tuple[Metric, ...], end: datetime, interval: str = "P1D") -> str:
    names = ",".join(quote(m.name) for m in metrics)
    return (
        f"{resource_id}/providers/Microsoft.Insights/metrics?api-version={METRICS_API}"
        f"&metricnames={names}&timespan={_timespan(end)}&interval={interval}&aggregation={aggregations(metrics)}"
    )


def split_url(resource_id: str, ratio: Ratio, end: datetime) -> str:
    """Daily request counts split into one series per value of the ratio's dimension."""
    split = quote(f"{ratio.dimension} eq '*'")
    return (
        f"{resource_id}/providers/Microsoft.Insights/metrics?api-version={METRICS_API}"
        f"&metricnames={quote(ratio.total)}&timespan={_timespan(end)}&interval=P1D&aggregation={ratio.aggregation}"
        f"&top={SPLIT_TOP}&$filter={split}"
    )


def row_metrics(target: Target, row: dict[str, Any]) -> tuple[Metric, ...]:
    """Metrics for the resource's main call: the target's metrics that apply, plus the ratio's counters unless they're split."""
    metrics = tuple(m for m in target.metrics if not m.when or row.get(m.when))
    ratio = target.ratio
    if ratio and not ratio.dimension:
        metrics += (Metric(ratio.total, "requests", COUNT, "requests"), Metric(ratio.failed, ratio.key, COUNT, ratio.label))
    return metrics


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
    digits = 2 if metric.kind == LATENCY else 1
    stats: dict[str, Any] = {"average": round(average, digits), "peak": round(max(peaks), digits), "days": days}
    if metric.kind == STORAGE:
        stats["latest"] = round(peaks[-1], 1)
    if metric.kind == RU:
        stats["days_peak_over_90"] = sum(1 for value in peaks if value > RU_BUSY_PEAK)
    if metric.kind == LATENCY:
        stats["days_slow"] = sum(1 for value in averages if value > SLOW_RESPONSE_S)
    return stats


def summarize(response: dict[str, Any], target: Target) -> dict[str, Any] | None:
    """Metrics response -> evidence.utilization, or None when the required (first) metric lacks history."""
    if not target.metrics:
        return None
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
        if metric.kind in (CPU, MEMORY, DISK, LIMIT) and values["average"] > HIGH_AVERAGE:
            severity = Severity.HIGH if values["average"] > VERY_HIGH_AVERAGE else Severity.MEDIUM
            high.append((metric, _describe(metric, values), severity))
        elif metric.kind == RU and values["days_peak_over_90"] > values["days"] / 2:
            reason = f"{metric.label} peaked above {RU_BUSY_PEAK:g}% on {values['days_peak_over_90']} of {values['days']} days"
            high.append((metric, reason, Severity.MEDIUM))
        elif metric.kind == LATENCY and values["days_slow"] > values["days"] / 2:
            severity = Severity.HIGH if values["average"] > VERY_SLOW_RESPONSE_S else Severity.MEDIUM
            reason = (f"{metric.label} averaged over {SLOW_RESPONSE_S:g}s on {values['days_slow']} of {values['days']} days "
                      f"(overall average {values['average']}s, peak {values['peak']}s)")
            high.append((metric, reason, severity))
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
    if verdict.kinds & {CPU, MEMORY, RU, LATENCY}:
        parts.append(target.scale)
    if DISK in verdict.kinds and target.disk_scale:
        parts.append(target.disk_scale)
    if LIMIT in verdict.kinds and target.limit_scale:
        parts.append(target.limit_scale)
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
    if storage:
        title = target.storage_title
    elif verdict.kinds == {LATENCY}:
        title = f"{target.label} has a high response time"
    else:
        title = f"{target.label} {phrase}"
    return Finding(
        id=make_finding_id(Source.METRICS, rule_id, resource_id),
        pillar=pillar,
        severity=verdict.severity,
        source=Source.METRICS,
        title=title,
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


def _dimension_value(series: dict[str, Any], dimension: str) -> str:
    for item in series.get("metadatavalues") or []:
        if str((item.get("name") or {}).get("value") or "").lower() == dimension.lower():
            return str(item.get("value") or "").lower()
    return ""


def ratio_counts(response: dict[str, Any], ratio: Ratio) -> tuple[list[float], list[float]]:
    """Per-interval (all requests, failed requests) from a metrics response."""
    aggregation = ratio.aggregation.lower()
    failed_values = {value.lower() for value in ratio.values}
    requests: list[float] = []
    failed: list[float] = []

    def add(into: list[float], points: list[dict[str, Any]]) -> None:
        into.extend([0.0] * (len(points) - len(into)))
        for index, point in enumerate(points):
            into[index] += float(point.get(aggregation) or 0)

    for item in response.get("value") or []:
        name = str((item.get("name") or {}).get("value") or "").lower()
        for series in item.get("timeseries") or []:
            points = series.get("data") or []
            if name == ratio.total.lower():
                add(requests, points)
                if ratio.dimension and _dimension_value(series, ratio.dimension) in failed_values:
                    add(failed, points)
            elif ratio.failed and name == ratio.failed.lower():
                add(failed, points)
    return requests, failed


def _failing_day(requests: float, failed: float, share: float) -> bool:
    return failed >= FAILED_DAY_MIN and 100 * failed / max(requests, failed) >= share


def summarize_ratio(response: dict[str, Any], ratio: Ratio, interval_hours: int = 24) -> dict[str, Any] | None:
    """Counts and shares of failed requests; None with less than MIN_DAYS since the first request.

    Request counters report 0 rather than no data before a resource has traffic, so history starts at the first
    interval with requests.
    """
    requests, failed = ratio_counts(response, ratio)
    failed.extend([0.0] * (len(requests) - len(failed)))
    pairs = list(zip(requests, failed))
    first = next((index for index, (r, f) in enumerate(pairs) if r or f), None)
    if first is None:
        return None
    pairs = pairs[first:]
    days = int(len(pairs) * interval_hours / 24)
    if days < MIN_DAYS:
        return None
    total_requests, total_failed = sum(r for r, _ in pairs), sum(f for _, f in pairs)
    peak = max((100 * f / max(r, f) for r, f in pairs if f), default=0.0)
    metric = ratio.failed or f"{ratio.total} where {ratio.dimension} is {' or '.join(ratio.values)}"
    return {
        "metric": metric,
        "requests": int(total_requests),
        ratio.key: int(total_failed),
        "share_percent": round(100 * total_failed / max(total_requests, total_failed, 1), 2),
        "peak_daily_share_percent": round(peak, 2),
        "days_over_threshold": sum(1 for r, f in pairs if _failing_day(r, f, ratio.share)),
        "days": days,
        "lookback_days": LOOKBACK_DAYS,
    }


def ratio_severity(ratio: Ratio, stats: dict[str, Any]) -> Severity | None:
    if stats["days_over_threshold"] < FAILED_DAYS:
        return None
    return Severity.HIGH if stats["share_percent"] >= ratio.high_share else Severity.MEDIUM


def to_ratio_finding(target: Target, ratio: Ratio, row: dict[str, Any], stats: dict[str, Any], severity: Severity) -> Finding:
    resource_id = str(row.get("id") or "")
    parts = parse_resource_id(resource_id)
    rule_id = f"WAF-UTIL-{target.key.upper()}-{ratio.suffix}"
    name = str(row.get("name") or parts["resource_name"])
    evidence: dict[str, Any] = {"utilization": stats}
    for key in ("size", "instances"):
        if row.get(key):
            evidence[key] = row[key]
    description = (
        f"{target.label} {name}: {stats[ratio.key]:,} of {stats['requests']:,} requests ({stats['share_percent']}%) were "
        f"{ratio.label} over {stats['days']} days; at least {ratio.share:g}% were {ratio.label} on "
        f"{stats['days_over_threshold']} days (peak {stats['peak_daily_share_percent']}% in a day)."
    )
    return Finding(
        id=make_finding_id(Source.METRICS, rule_id, resource_id),
        pillar=ratio.pillar,
        severity=severity,
        source=Source.METRICS,
        title=ratio.title,
        description=description,
        recommendation=ratio.recommendation,
        category="Utilization",
        rule_id=rule_id,
        resource_id=resource_id,
        resource_name=name,
        resource_type=parts["resource_type"],
        resource_group=parts["resource_group"],
        subscription_id=parts["subscription_id"],
        learn_more_url=ratio.learn_more_url or target.learn_more_url,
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
        return CollectorOutput([], "No VMs, scale sets, App Service plans or apps, databases, caches, Cosmos DB accounts, "
                                   "AKS clusters, storage accounts, key vaults, messaging namespaces, or Azure OpenAI accounts to check.")
    inventories = await asyncio.gather(*(arm.resource_graph(t.query, ctx.subscription_ids, max_rows=MAX_RESOURCES) for t in targets))
    groups = [(target, [row for row in rows if row.get("id")]) for target, rows in zip(targets, inventories)]
    work = interleave(groups)
    skipped = max(len(work) - MAX_RESOURCES, 0)
    work = work[:MAX_RESOURCES]
    end = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    slots = asyncio.Semaphore(CONCURRENCY)
    reduced: list[str] = []
    no_history: list[str] = []
    split_errors: list[str] = []

    async def fetch(target: Target, resource_id: str, metrics: tuple[Metric, ...]) -> dict[str, Any]:
        try:
            return await arm.get(metrics_url(resource_id, metrics, end, target.interval))
        except ArmError as exc:
            # 400 means one of the optional metrics isn't defined for this resource; keep the required one.
            if exc.status_code != 400 or len(metrics) == 1:
                raise
            reduced.append(resource_id)
            return await arm.get(metrics_url(resource_id, metrics[:1], end, target.interval))

    async def check(target: Target, row: dict[str, Any]) -> list[Finding] | str:
        resource_id = str(row["id"])
        metrics = row_metrics(target, row)
        split = target.ratio if target.ratio and target.ratio.dimension else None
        response = split_response = None
        async with slots:
            try:
                if metrics:
                    response = await fetch(target, resource_id, metrics)
                if split:
                    try:
                        split_response = await arm.get(split_url(resource_id, split, end))
                    except Exception as exc:
                        if not metrics:
                            raise
                        split_errors.append(f"{row.get('name')}: {str(exc)[:120]}")
            except Exception as exc:  # One resource's metrics failing shouldn't fail the collector.
                return f"{row.get('name')}: {str(exc)[:120]}"
        findings: list[Finding] = []
        judged = False
        if response is not None and (utilization := summarize(response, target)) is not None:
            judged = True
            auto_grow = str(row.get("auto_grow") or "").lower() == "enabled"
            findings += [to_finding(target, row, utilization, verdict) for verdict in classify(target, utilization, auto_grow)]
        ratio_response = split_response if split else response
        if target.ratio and ratio_response is not None:
            if (stats := summarize_ratio(ratio_response, target.ratio, target.interval_hours)) is not None:
                judged = True
                if severity := ratio_severity(target.ratio, stats):
                    findings.append(to_ratio_finding(target, target.ratio, row, stats, severity))
        if not judged:
            no_history.append(resource_id)
        return findings

    results = await asyncio.gather(*(check(target, row) for target, row in work))
    findings = [f for r in results if isinstance(r, list) for f in r]
    errors = [r for r in results if isinstance(r, str)]
    if work and len(errors) == len(work):
        raise RuntimeError(f"Metrics failed for all {len(work)} resources, e.g. {errors[0]}")
    counts = Counter(target.label for target, _ in work)
    checked = ", ".join(f"{count} {label}" for label, count in counts.items()) or "no resources"
    used = {target.key: target for target, _ in work}.values()
    checks = ["utilization (CPU, memory, disk, network, storage, throughput, and response time, as available)"] \
        if any(t.metrics for t in used) else []
    checks += sorted({t.ratio.check for t in used if t.ratio})
    listed = " and ".join([", ".join(checks[:-1]), checks[-1]] if len(checks) > 1 else checks) or "metrics"
    notes = f"Checked {listed} over {LOOKBACK_DAYS} days for {len(work)} resources ({checked})."
    if skipped:
        notes += f" Skipped {skipped} beyond the {MAX_RESOURCES}-resource limit."
    if no_history:
        notes += f" {len(no_history)} had less than {MIN_DAYS} days of data or no requests."
    if reduced:
        notes += f" {len(reduced)} didn't support every metric, so only the primary metric was read."
    if split_errors:
        notes += f" Request-rate metrics failed for {len(split_errors)}, e.g. {split_errors[0]}"
    if errors:
        notes += f" {len(errors)} failed, e.g. {errors[0]}"
    return CollectorOutput(findings, notes)
