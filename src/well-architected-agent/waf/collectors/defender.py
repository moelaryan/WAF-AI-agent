"""Microsoft Defender for Cloud unhealthy security assessments (Security pillar)."""

from __future__ import annotations

from typing import Any

from ..arm import ArmClient
from ..models import Finding, Pillar, Severity, Source, clean_text, make_finding_id, parse_resource_id, to_severity
from . import CollectorOutput, ScanContext

QUERY = """
securityresources
| where type =~ 'microsoft.security/assessments'
| where tostring(properties.status.code) =~ 'Unhealthy'
| extend resourceId = tostring(coalesce(properties.resourceDetails.Id, properties.resourceDetails.ResourceId, properties.resourceDetails.id))
| project name, subscriptionId, resourceId,
    displayName = tostring(properties.displayName),
    severity = tostring(properties.metadata.severity),
    riskLevel = tostring(properties.risk.level),
    description = tostring(properties.metadata.description),
    remediation = tostring(properties.metadata.remediationDescription),
    category = tostring(properties.metadata.recommendationCategory),
    effort = tostring(properties.metadata.implementationEffort),
    resourceType = tostring(properties.resourceDetails.ResourceType),
    portalLink = tostring(properties.links.azurePortal)
"""


def to_finding(row: dict[str, Any]) -> Finding:
    resource_id = str(row.get("resourceId") or f"/subscriptions/{row.get('subscriptionId', '')}")
    parts = parse_resource_id(resource_id)
    severity = to_severity(row.get("severity"), Severity.MEDIUM)
    if str(row.get("riskLevel", "")).lower() == "critical":
        severity = Severity.HIGH
    link = str(row.get("portalLink") or "")
    evidence = {
        key: row[value]
        for key, value in (("risk_level", "riskLevel"), ("implementation_effort", "effort"))
        if row.get(value)
    }
    return Finding(
        id=make_finding_id(Source.DEFENDER, str(row.get("name", "")), resource_id),
        pillar=Pillar.SECURITY,
        severity=severity,
        source=Source.DEFENDER,
        title=clean_text(row.get("displayName"), 300),
        description=clean_text(row.get("description"), 1000),
        recommendation=clean_text(row.get("remediation"), 1500),
        category=str(row.get("category") or ""),
        rule_id=str(row.get("name") or ""),
        resource_id=resource_id,
        resource_name=parts["resource_name"],
        resource_type=parts["resource_type"] or str(row.get("resourceType") or ""),
        resource_group=parts["resource_group"],
        subscription_id=parts["subscription_id"] or str(row.get("subscriptionId", "")),
        learn_more_url=link if not link or link.startswith("http") else f"https://{link}",
        evidence=evidence,
    )


async def collect(arm: ArmClient, ctx: ScanContext) -> CollectorOutput:
    rows = await arm.resource_graph(QUERY, ctx.subscription_ids)
    return CollectorOutput([to_finding(row) for row in rows])
