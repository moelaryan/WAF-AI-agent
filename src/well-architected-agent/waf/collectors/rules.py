"""Custom Well-Architected checks that fill gaps not covered by Advisor, Defender, or APRL.

Each rule is a Resource Graph query over configuration, so it works on day one without metric history: idle and
unattached resources (Cost Optimization), and fixed capacity, missing autoscale, slow disks and networking, and
limited tiers (Performance Efficiency).
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any

from ..arm import ArmClient
from ..models import Finding, Pillar, Severity, Source, make_finding_id, parse_resource_id
from . import CollectorOutput, ScanContext


@dataclass(frozen=True)
class Rule:
    id: str
    pillar: Pillar
    severity: Severity
    resource_type: str
    title: str
    recommendation: str
    learn_more_url: str
    query: str
    # Deleting or deallocating the resource saves its full cost, so its monthly cost is the savings estimate.
    savings_is_resource_cost: bool = False


RULES: tuple[Rule, ...] = (
    Rule(
        id="WAF-COST-001",
        pillar=Pillar.COST,
        severity=Severity.HIGH,
        resource_type="microsoft.compute/virtualmachines",
        title="Virtual machine is stopped but not deallocated",
        recommendation="A VM stopped from inside the guest OS still reserves compute and is billed. Deallocate it "
        "(az vm deallocate) or delete it if it's no longer needed.",
        learn_more_url="https://learn.microsoft.com/azure/virtual-machines/states-billing",
        query="""
resources
| where type =~ 'microsoft.compute/virtualmachines'
| extend powerState = tostring(properties.extended.instanceView.powerState.code)
| where powerState =~ 'PowerState/stopped'
| project id, name, powerState, vmSize = tostring(properties.hardwareProfile.vmSize)
""",
        savings_is_resource_cost=True,
    ),
    Rule(
        id="WAF-COST-002",
        pillar=Pillar.COST,
        severity=Severity.MEDIUM,
        resource_type="microsoft.web/serverfarms",
        title="App Service plan has no apps",
        recommendation="Dedicated App Service plans are billed whether or not they host apps. Delete the empty plan "
        "or consolidate apps onto it.",
        learn_more_url="https://learn.microsoft.com/azure/app-service/overview-manage-costs",
        query="""
resources
| where type =~ 'microsoft.web/serverfarms'
| where toint(properties.numberOfSites) == 0
| where tostring(sku.tier) !in~ ('Free', 'Shared', 'Dynamic', 'FlexConsumption')
| project id, name, skuName = tostring(sku.name), skuTier = tostring(sku.tier)
""",
        savings_is_resource_cost=True,
    ),
    Rule(
        id="WAF-COST-003",
        pillar=Pillar.COST,
        severity=Severity.MEDIUM,
        resource_type="microsoft.compute/disks",
        title="Managed disk is not attached to any VM",
        recommendation="Unattached disks keep incurring storage charges. Snapshot the disk if you might need the data, "
        "then delete it.",
        learn_more_url="https://learn.microsoft.com/azure/virtual-machines/disks-find-unattached-portal",
        query="""
resources
| where type =~ 'microsoft.compute/disks'
| where tostring(properties.diskState) =~ 'Unattached'
| project id, name, diskSku = tostring(sku.name), diskSizeGB = toint(properties.diskSizeGB)
""",
        savings_is_resource_cost=True,
    ),
    Rule(
        id="WAF-COST-004",
        pillar=Pillar.COST,
        severity=Severity.LOW,
        resource_type="microsoft.network/publicipaddresses",
        title="Public IP address is not associated with any resource",
        recommendation="Standard SKU public IP addresses are billed even when unused. Delete the address if it isn't "
        "reserved for a planned use.",
        learn_more_url="https://learn.microsoft.com/azure/virtual-network/ip-services/public-ip-addresses",
        query="""
resources
| where type =~ 'microsoft.network/publicipaddresses'
| where isnull(properties.ipConfiguration) and isnull(properties.natGateway)
| project id, name, sku = tostring(sku.name), allocation = tostring(properties.publicIPAllocationMethod)
""",
        savings_is_resource_cost=True,
    ),
    Rule(
        id="WAF-PERF-001",
        pillar=Pillar.PERFORMANCE,
        severity=Severity.MEDIUM,
        resource_type="microsoft.compute/disks",
        title="VM OS disk uses Standard HDD",
        recommendation="Standard HDD OS disks have low, variable IOPS and slow boot and patching. Use Standard SSD or "
        "Premium SSD for OS disks of production VMs.",
        learn_more_url="https://learn.microsoft.com/azure/virtual-machines/disks-types",
        query="""
resources
| where type =~ 'microsoft.compute/disks'
| where sku.name =~ 'Standard_LRS' and isnotempty(properties.osType) and isnotempty(managedBy)
| project id, name, diskSku = tostring(sku.name), attachedTo = tostring(managedBy)
""",
    ),
    Rule(
        id="WAF-PERF-002",
        pillar=Pillar.PERFORMANCE,
        severity=Severity.MEDIUM,
        resource_type="microsoft.web/serverfarms",
        title="App Service plan has no autoscale setting",
        recommendation="The plan runs a fixed number of instances, so it can't add capacity under load. Add an "
        "autoscale setting with CPU or memory rules (at least two instances for production), or turn on automatic "
        "scaling for Premium v2 and v3 plans.",
        learn_more_url="https://learn.microsoft.com/azure/app-service/manage-automatic-scaling",
        # Consumption, Flex Consumption, Elastic Premium, and Logic Apps plans scale on their own.
        query="""
resources
| where type =~ 'microsoft.web/serverfarms'
| where tostring(sku.tier) !in~ ('Free', 'Shared', 'Dynamic', 'FlexConsumption', 'ElasticPremium', 'WorkflowStandard')
| where toint(properties.numberOfSites) > 0 and coalesce(tobool(properties.elasticScaleEnabled), false) == false
| extend targetId = tolower(id)
| join kind=leftouter (
    resources
    | where type =~ 'microsoft.insights/autoscalesettings' and coalesce(tobool(properties.enabled), false)
    | project targetId = tolower(tostring(properties.targetResourceUri)), autoscale = name
) on targetId
| where isempty(autoscale)
| project id, name, skuName = tostring(sku.name), skuTier = tostring(sku.tier), instances = toint(sku.capacity)
""",
    ),
    Rule(
        id="WAF-PERF-003",
        pillar=Pillar.PERFORMANCE,
        severity=Severity.MEDIUM,
        resource_type="microsoft.compute/virtualmachinescalesets",
        title="VM scale set has no autoscale setting",
        recommendation="The scale set runs a fixed instance count, so it can't add instances under load. Add an "
        "autoscale setting with metric rules (CPU, memory, or queue length) or predictive autoscale.",
        learn_more_url="https://learn.microsoft.com/azure/virtual-machine-scale-sets/virtual-machine-scale-sets-autoscale-overview",
        # AKS node pools are scaled by the cluster autoscaler (WAF-PERF-004).
        query="""
resources
| where type =~ 'microsoft.compute/virtualmachinescalesets'
| where tostring(properties.orchestrationMode) !~ 'Flexible' and toint(sku.capacity) > 0
| where isempty(tags['aks-managed-poolName'])
| extend targetId = tolower(id)
| join kind=leftouter (
    resources
    | where type =~ 'microsoft.insights/autoscalesettings' and coalesce(tobool(properties.enabled), false)
    | project targetId = tolower(tostring(properties.targetResourceUri)), autoscale = name
) on targetId
| where isempty(autoscale)
| project id, name, size = tostring(sku.name), instances = toint(sku.capacity)
""",
    ),
    Rule(
        id="WAF-PERF-004",
        pillar=Pillar.PERFORMANCE,
        severity=Severity.MEDIUM,
        resource_type="microsoft.containerservice/managedclusters",
        title="AKS node pools have the cluster autoscaler disabled",
        recommendation="Node pools without the cluster autoscaler can't add nodes when pods are pending. Enable the "
        "cluster autoscaler with minimum and maximum counts on these pools, or use node auto-provisioning.",
        learn_more_url="https://learn.microsoft.com/azure/aks/cluster-autoscaler",
        # Clusters with node auto-provisioning (AKS Automatic) don't use per-pool autoscaling.
        query="""
resources
| where type =~ 'microsoft.containerservice/managedclusters'
| where tostring(properties.nodeProvisioningProfile.mode) !~ 'Auto'
| mv-expand pool = properties.agentPoolProfiles
| where coalesce(tobool(pool.enableAutoScaling), false) == false
| summarize poolsWithoutAutoscaler = make_list(tostring(pool.name)), nodes = sum(toint(pool['count'])) by id, name
""",
    ),
    Rule(
        id="WAF-PERF-005",
        pillar=Pillar.PERFORMANCE,
        severity=Severity.LOW,
        resource_type="microsoft.network/networkinterfaces",
        title="VM network interface has accelerated networking disabled",
        recommendation="Accelerated networking bypasses the host's virtual switch, lowering latency, jitter, and CPU "
        "use. Deallocate the VM and enable it on its network interfaces if the VM size supports it.",
        learn_more_url="https://learn.microsoft.com/azure/virtual-network/accelerated-networking-overview",
        # Reported on the VM. A-series, B-series v1, and Basic sizes don't support accelerated networking.
        query="""
resources
| where type =~ 'microsoft.network/networkinterfaces'
| where coalesce(tobool(properties.enableAcceleratedNetworking), false) == false and isnotempty(properties.virtualMachine.id)
| project nic = name, vmId = tolower(tostring(properties.virtualMachine.id))
| join kind=inner (
    resources
    | where type =~ 'microsoft.compute/virtualmachines'
    | extend vmSize = tostring(properties.hardwareProfile.vmSize)
    | where vmSize !startswith 'Basic_' and vmSize !startswith 'Standard_A' and not(vmSize matches regex @'(?i)^Standard_B[0-9]+[a-z]*$')
    | project vmId = tolower(id), id, name, vmSize
) on vmId
| summarize nics = make_list(nic) by id, name, vmSize
""",
    ),
    Rule(
        id="WAF-PERF-006",
        pillar=Pillar.PERFORMANCE,
        severity=Severity.MEDIUM,
        resource_type="microsoft.cache/redis",
        title="Azure Cache for Redis uses the Basic tier",
        recommendation="Basic caches run on a single node with no replica and no SLA, and their performance is "
        "variable. Move production caches to Standard or Premium (or Azure Managed Redis) for a replica, failover, "
        "and higher throughput; this also improves reliability.",
        learn_more_url="https://learn.microsoft.com/azure/azure-cache-for-redis/cache-overview#service-tiers",
        query="""
resources
| where type =~ 'microsoft.cache/redis'
| extend tier = tostring(coalesce(properties.sku.name, sku.name))
| where tier =~ 'Basic'
| project id, name, tier, size = strcat(tostring(coalesce(properties.sku.family, sku.family)), tostring(coalesce(properties.sku.capacity, sku.capacity)))
""",
    ),
    Rule(
        id="WAF-PERF-007",
        pillar=Pillar.PERFORMANCE,
        severity=Severity.MEDIUM,
        resource_type="microsoft.network/applicationgateways",
        title="Application Gateway uses the retired v1 SKU",
        recommendation="Application Gateway v1 (Standard and WAF tiers) is retired, has limited fixed-instance scaling, "
        "and lacks newer features. Migrate to Standard_v2 or WAF_v2 with autoscaling and zone redundancy.",
        learn_more_url="https://learn.microsoft.com/azure/application-gateway/migrate-v1-v2",
        query="""
resources
| where type =~ 'microsoft.network/applicationgateways'
| where tostring(properties.sku.tier) in~ ('Standard', 'WAF')
| project id, name, sku = tostring(properties.sku.name), tier = tostring(properties.sku.tier), instances = toint(properties.sku.capacity)
""",
    ),
)

RULES_BY_ID = {rule.id: rule for rule in RULES}


def to_finding(rule: Rule, row: dict[str, Any]) -> Finding:
    resource_id = str(row.get("id") or "")
    parts = parse_resource_id(resource_id)
    evidence = {k: v for k, v in row.items() if k not in ("id", "name") and v not in (None, "")}
    return Finding(
        id=make_finding_id(Source.RULES, rule.id, resource_id),
        pillar=rule.pillar,
        severity=rule.severity,
        source=Source.RULES,
        title=rule.title,
        description=rule.title,
        recommendation=rule.recommendation,
        category=rule.pillar.value,
        rule_id=rule.id,
        resource_id=resource_id,
        resource_name=str(row.get("name") or parts["resource_name"]),
        resource_type=parts["resource_type"],
        resource_group=parts["resource_group"],
        subscription_id=parts["subscription_id"],
        learn_more_url=rule.learn_more_url,
        evidence=evidence,
    )


async def collect(arm: ArmClient, ctx: ScanContext) -> CollectorOutput:
    selected = [rule for rule in RULES if rule.resource_type in ctx.resource_types]

    async def run(rule: Rule) -> list[Finding]:
        return [to_finding(rule, row) for row in await arm.resource_graph(rule.query, ctx.subscription_ids)]

    results = await asyncio.gather(*(run(rule) for rule in selected), return_exceptions=True)
    findings: list[Finding] = []
    failures = []
    for rule, result in zip(selected, results):
        if isinstance(result, BaseException):
            failures.append(f"{rule.id}: {result}")
        else:
            findings.extend(result)
    notes = f"Ran {len(selected) - len(failures)}/{len(selected)} custom rules"
    notes += f" ({', '.join(rule.id for rule in selected)})." if selected else "."
    if failures:
        notes += f" Failed: {'; '.join(failures)[:300]}"
    return CollectorOutput(findings, notes)
