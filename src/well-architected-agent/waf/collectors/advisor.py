"""Azure Advisor recommendations (Reliability, Cost, Operational Excellence, Performance).

Advisor's Security category mirrors Microsoft Defender for Cloud, which is collected separately,
so it's excluded here to avoid duplicate findings.
"""

from __future__ import annotations

from typing import Any

from ..arm import ArmClient
from ..models import Finding, Pillar, Source, clean_text, make_finding_id, parse_resource_id, to_severity
from . import CollectorOutput, ScanContext

CATEGORY_TO_PILLAR = {
    "highavailability": Pillar.RELIABILITY,
    "cost": Pillar.COST,
    "operationalexcellence": Pillar.OPERATIONAL_EXCELLENCE,
    "performance": Pillar.PERFORMANCE,
    "security": Pillar.SECURITY,
}

QUERY = """
advisorresources
| where type =~ 'microsoft.advisor/recommendations'
| where tostring(properties.category) !~ 'Security'
| where tostring(properties.recommendationStatus) !~ 'Completed'
| project id, subscriptionId,
    category = tostring(properties.category),
    impact = tostring(properties.impact),
    problem = tostring(properties.shortDescription.problem),
    solution = tostring(properties.shortDescription.solution),
    impactedField = tostring(properties.impactedField),
    impactedValue = tostring(properties.impactedValue),
    resourceId = tostring(properties.resourceMetadata.resourceId),
    recommendationTypeId = tostring(properties.recommendationTypeId),
    learnMoreLink = tostring(properties.learnMoreLink),
    extendedProperties = properties.extendedProperties,
    savings = properties.savings
"""


def _to_float(value: Any) -> float | None:
    try:
        return float(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None


def monthly_savings(extended: dict[str, Any] | None, savings: dict[str, Any] | None) -> tuple[float | None, str | None]:
    """Advisor reports savings as monthly (savingsAmount), annual, or daily (preview recommendations)."""
    extended = extended or {}
    currency = extended.get("savingsCurrency") or (savings or {}).get("providerCurrency") or None
    if (amount := _to_float(extended.get("savingsAmount"))) is not None:
        return amount, currency
    if (annual := _to_float(extended.get("annualSavingsAmount"))) is not None:
        return annual / 12, currency
    daily = _to_float(((savings or {}).get("retail") or {}).get("dailyPotentialSavings"))
    if daily is not None:
        return daily * 365 / 12, currency
    return None, currency


def _resource_id(row: dict[str, Any]) -> str:
    if row.get("resourceId"):
        return row["resourceId"]
    rec_id = str(row.get("id", ""))
    marker = rec_id.lower().find("/providers/microsoft.advisor/recommendations/")
    return rec_id[:marker] if marker > 0 else f"/subscriptions/{row.get('subscriptionId', '')}"


def to_finding(row: dict[str, Any]) -> Finding | None:
    pillar = CATEGORY_TO_PILLAR.get(str(row.get("category", "")).lower())
    if pillar is None:
        return None
    resource_id = _resource_id(row)
    parts = parse_resource_id(resource_id)
    savings, currency = monthly_savings(row.get("extendedProperties"), row.get("savings"))
    problem = clean_text(row.get("problem"), 300)
    solution = clean_text(row.get("solution"), 600)
    rule_id = str(row.get("recommendationTypeId") or problem)
    evidence = {k: v for k, v in (row.get("extendedProperties") or {}).items() if v not in (None, "")}
    return Finding(
        id=make_finding_id(Source.ADVISOR, rule_id, resource_id),
        pillar=pillar,
        severity=to_severity(row.get("impact")),
        source=Source.ADVISOR,
        title=problem or solution,
        description=problem,
        recommendation=solution,
        category=str(row.get("category", "")),
        rule_id=rule_id,
        resource_id=resource_id,
        resource_name=parts["resource_name"] or str(row.get("impactedValue", "")),
        resource_type=parts["resource_type"] or str(row.get("impactedField", "")),
        resource_group=parts["resource_group"],
        subscription_id=parts["subscription_id"] or str(row.get("subscriptionId", "")),
        monthly_savings=round(savings, 2) if savings is not None else None,
        currency=currency,
        learn_more_url=str(row.get("learnMoreLink") or ""),
        evidence=dict(list(evidence.items())[:12]),
    )


async def collect(arm: ArmClient, ctx: ScanContext) -> CollectorOutput:
    rows = await arm.resource_graph(QUERY, ctx.subscription_ids)
    return CollectorOutput([f for f in (to_finding(row) for row in rows) if f is not None])
