"""Custom Well-Architected checks that fill gaps not covered by Advisor, Defender, or APRL."""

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
    notes = f"Ran {len(selected) - len(failures)}/{len(selected)} custom rules."
    if failures:
        notes += f" Failed: {'; '.join(failures)[:300]}"
    return CollectorOutput(findings, notes)
