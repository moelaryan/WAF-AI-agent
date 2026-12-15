"""Compact, LLM-friendly views over a scan result."""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from .models import PILLAR_ORDER, SEVERITY_RANK, Finding, ScanResult, Severity


def _money(amount: float | None) -> float | None:
    return round(amount, 2) if amount else None


def compact(finding: Finding) -> dict[str, Any]:
    row = {
        "id": finding.id,
        "pillar": finding.pillar.value,
        "severity": finding.severity.value,
        "title": finding.title,
        "resource": finding.resource_name,
        "resource_group": finding.resource_group,
        "resource_type": finding.resource_type,
        "source": finding.source.value,
    }
    if finding.monthly_savings:
        row["monthly_savings"] = _money(finding.monthly_savings)
    return row


def group_findings(findings: list[Finding]) -> list[dict[str, Any]]:
    """Group findings that share the same recommendation across resources."""
    groups: dict[tuple[str, str], list[Finding]] = defaultdict(list)
    for finding in findings:
        groups[(finding.source.value, finding.rule_id or finding.title)].append(finding)
    result = []
    for (source, rule_id), members in groups.items():
        first = members[0]
        savings = sum(f.monthly_savings or 0 for f in members)
        result.append(
            {
                "recommendation": first.title,
                "pillar": first.pillar.value,
                "severity": max((f.severity for f in members), key=SEVERITY_RANK.get).value,
                "source": source,
                "rule_id": rule_id,
                "affected_resources": len({f.resource_id.lower() for f in members}),
                "monthly_savings": _money(savings),
                "example_finding_ids": [f.id for f in members[:3]],
            }
        )
    result.sort(key=lambda g: (-SEVERITY_RANK[Severity(g["severity"])], -(g["monthly_savings"] or 0), -g["affected_resources"]))
    return result


def build_summary(scan: ScanResult, top_n: int = 15) -> dict[str, Any]:
    by_pillar: dict[str, dict[str, int]] = {p.value: {"High": 0, "Medium": 0, "Low": 0, "total": 0} for p in PILLAR_ORDER}
    for finding in scan.findings:
        bucket = by_pillar[finding.pillar.value]
        bucket[finding.severity.value] += 1
        bucket["total"] += 1
    savings = sum(f.monthly_savings or 0 for f in scan.findings)
    currencies = Counter(f.currency for f in scan.findings if f.currency)
    summary: dict[str, Any] = {
        "scan_id": scan.scan_id,
        "scanned_at": scan.completed_at.isoformat(timespec="seconds"),
        "subscriptions": scan.subscription_ids,
        "resources_scanned": scan.resource_count,
        "resource_types_scanned": len(scan.resource_types),
        "total_findings": len(scan.findings),
        "findings_by_pillar": by_pillar,
        "estimated_monthly_savings": {
            "amount": round(savings, 2),
            "currency": currencies.most_common(1)[0][0] if currencies else (scan.cost.currency if scan.cost else "USD"),
            "note": "Sum of Advisor savings estimates and the cost of idle resources; not additive with reservations.",
        },
        "top_recommendations": group_findings(scan.findings)[:top_n],
        "collectors": [s.model_dump(exclude_none=True) for s in scan.collectors],
    }
    if scan.cost:
        summary["spend_last_30_days"] = {"amount": scan.cost.total, "currency": scan.cost.currency}
    return summary


def filter_findings(
    findings: list[Finding],
    *,
    pillar: str | None = None,
    severity: str | None = None,
    resource_group: str | None = None,
    resource_type: str | None = None,
    source: str | None = None,
    search: str | None = None,
) -> list[Finding]:
    def matches(finding: Finding) -> bool:
        if pillar and finding.pillar.value.lower() != pillar.lower():
            return False
        if severity and finding.severity.value.lower() != severity.lower():
            return False
        if resource_group and finding.resource_group.lower() != resource_group.lower():
            return False
        if resource_type and resource_type.lower() not in finding.resource_type.lower():
            return False
        if source and source.lower() not in finding.source.value.lower():
            return False
        if search:
            haystack = " ".join((finding.title, finding.resource_name, finding.description, finding.rule_id)).lower()
            if search.lower() not in haystack:
                return False
        return True

    return [f for f in findings if matches(f)]
