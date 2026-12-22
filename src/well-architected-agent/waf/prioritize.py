"""Goal-aligned prioritization at three levels: recommendations, applications, and architecture themes."""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any

from .applications import AppIndex, application_footprint, build_index
from .lenses import Lens, get_lens
from .models import PILLAR_ORDER, SEVERITY_RANK, Finding, Pillar, ScanResult, Source
from .profile import CRITICALITY_WEIGHT, PRIORITY_WEIGHT, Application, Priority, Profile
from .themes import THEMES_BY_ID, Theme, effects_for, effort_for, theme_for
from .tracking import TrackingRecord, status_of

EFFORT_FACTOR = {"Low": 1.2, "Medium": 1.0, "High": 0.8}
SUPPORTS_HIGH_GOAL = 1.1
CONFLICTS_HIGH_GOAL = 0.85
# Defender reports each vulnerable package separately ("Update openssl"); treat them as one recommendation.
VULNERABLE_PACKAGE = re.compile(r"^update \S+$", re.IGNORECASE)
VULNERABLE_PACKAGES_KEY = "vulnerable-software-packages"
VULNERABLE_PACKAGES_TITLE = "Update software packages with known vulnerabilities"


@dataclass
class Group:
    """Findings that share one recommendation (same source and rule) across resources."""

    key: tuple[str, str]
    title: str = ""
    findings: list[Finding] = field(default_factory=list)
    apps: dict[str, Application] = field(default_factory=dict)
    weights: list[float] = field(default_factory=list)  # criticality weight per finding

    @property
    def criticality(self) -> float:
        """Average criticality across affected resources, nudged toward the most critical one."""
        if not self.weights:
            return 1.0
        mean = sum(self.weights) / len(self.weights)
        return mean + 0.25 * (max(self.weights) - mean)


def _savings_factor(savings: float, monthly_spend: float) -> float:
    """Weight savings by their share of spend (10% of spend doubles the score), or by magnitude without spend data."""
    if savings <= 0:
        return 1.0
    if monthly_spend > 0:
        return 1 + min(10 * savings / monthly_spend, 1.5)
    return 1 + min(math.log10(1 + savings) / 3, 1)


def _impact(severity: int, criticality: float, breadth: float, savings_factor: float) -> str:
    value = severity * criticality * breadth * savings_factor
    return "High" if value >= 2.8 else "Medium" if value >= 1.5 else "Low"


def _resource_cost(scan: ScanResult, findings: list[Finding]) -> float:
    ids = {f.resource_id.lower() for f in findings}
    return round(sum(scan.resource_costs.get(rid, 0.0) for rid in ids), 2)


def _goal_alignment(effects: dict[Pillar, int], primary: Pillar, profile: Profile) -> tuple[float, list[str], list[dict[str, str]]]:
    factor, supports, conflicts = 1.0, [], []
    for pillar, effect in effects.items():
        goal = profile.goal(pillar)
        if pillar == primary or goal.priority != Priority.HIGH:
            continue
        if effect > 0:
            factor *= SUPPORTS_HIGH_GOAL
            supports.append(pillar.value)
        elif effect < 0:
            factor *= CONFLICTS_HIGH_GOAL
            conflicts.append({"pillar": pillar.value, "objective": goal.objective} if goal.objective else {"pillar": pillar.value})
    return factor, supports, conflicts


def status_summary(findings: list[Finding], tracking: dict[str, TrackingRecord]) -> dict[str, Any]:
    counts = Counter(status_of(tracking, f.id).value for f in findings)
    return {"status": next(iter(counts)) if len(counts) == 1 else "Mixed", "status_counts": dict(counts)}


def score_group(group: Group, scan: ScanResult, profile: Profile, tracking: dict[str, TrackingRecord] | None = None,
                lens: Lens | None = None) -> dict[str, Any] | None:
    first = group.findings[0]
    goal = profile.goal(first.pillar)
    goal_weight = PRIORITY_WEIGHT[goal.priority]
    if goal_weight == 0:
        return None
    lens_weight = lens.weight(first.pillar) if lens else 1.0
    theme = theme_for(first)
    effects = effects_for(first, theme)
    effort, effort_basis = effort_for(first, theme)
    severity = max(SEVERITY_RANK[f.severity] for f in group.findings)
    resources = len({f.resource_id.lower() for f in group.findings})
    savings = round(sum(f.monthly_savings or 0 for f in group.findings), 2)
    breadth = 1 + min(math.log2(max(resources, 1)) / 6, 1)
    savings_factor = _savings_factor(savings, scan.cost.total if scan.cost else 0.0)
    alignment, supports, conflicts = _goal_alignment(effects, first.pillar, profile)
    score = severity * goal_weight * lens_weight * group.criticality * breadth * savings_factor * EFFORT_FACTOR[effort] * alignment
    impact = _impact(severity, group.criticality, breadth, savings_factor)

    why = [f"{['Low', 'Medium', 'High'][severity - 1]} severity from {first.source.value}"]
    why.append(f"{first.pillar.value} goal priority: {goal.priority.value}" + (f" ({goal.objective})" if goal.objective else ""))
    if lens and (lens_reason := lens.reason(first.pillar)):
        why.append(lens_reason)
    apps_by_criticality = sorted(group.apps.values(), key=lambda app: -CRITICALITY_WEIGHT[app.criticality])
    if len(apps_by_criticality) > 2:
        top = apps_by_criticality[0]
        why.append(f"Affects {len(apps_by_criticality)} applications, including {top.name} ({top.criticality.value})")
    else:
        why += [f"Affects {app.name} ({app.criticality.value})" for app in apps_by_criticality]
    if savings:
        why.append(f"Estimated savings {savings:,.2f}/month")
    if resources > 1:
        why.append(f"{resources} resources affected")
    if len(group.findings) > resources:
        why.append(f"{len(group.findings)} findings in total")
    why += [f"Also supports your High-priority {pillar} goal" for pillar in supports]
    why += [f"May work against your High-priority {c['pillar']} goal" for c in conflicts]

    item: dict[str, Any] = {
        "recommendation": group.title or first.title,
        "pillar": first.pillar.value,
        "severity": ["Low", "Medium", "High"][severity - 1],
        "source": first.source.value,
        "rule_id": group.key[1],
        "theme": theme.name,
        "score": round(score, 1),
        "impact": impact,
        "effort": effort,
        "effort_basis": effort_basis,
        "quick_win": impact == "High" and effort == "Low",
        "affected_resources": resources,
        "applications": [app.name for app in apps_by_criticality],
        "why": why,
        "tradeoffs": {
            "improves": [p.value for p in PILLAR_ORDER if effects.get(p, 0) > 0],
            "may_cost": [p.value for p in PILLAR_ORDER if effects.get(p, 0) < 0],
            "note": theme.tradeoff,
            "conflicts_with_goals": conflicts,
        },
        "finding_ids": [f.id for f in group.findings[:5]],
    }
    if savings:
        item["monthly_savings"] = savings
    if cost := _resource_cost(scan, group.findings):
        item["affected_resources_monthly_cost"] = cost
    if tracking is not None:
        item.update(status_summary(group.findings, tracking))
    return item


def group_key(finding: Finding) -> tuple[tuple[str, str], str]:
    if finding.source == Source.DEFENDER and VULNERABLE_PACKAGE.match(finding.title):
        return (finding.source.value, VULNERABLE_PACKAGES_KEY), VULNERABLE_PACKAGES_TITLE
    return (finding.source.value, finding.rule_id or finding.title), finding.title


def build_groups(scan: ScanResult, index: AppIndex, findings: list[Finding] | None = None) -> list[Group]:
    groups: dict[tuple[str, str], Group] = {}
    for finding in scan.findings if findings is None else findings:
        key, title = group_key(finding)
        group = groups.setdefault(key, Group(key, title))
        group.findings.append(finding)
        apps = index.apps_for(finding.resource_id, finding.resource_group)
        group.weights.append(max((CRITICALITY_WEIGHT[app.criticality] for app in apps), default=1.0))
        for app in apps:
            group.apps.setdefault(app.name, app)
    return list(groups.values())


def rank_recommendations(
    scan: ScanResult,
    profile: Profile,
    *,
    pillar: str | None = None,
    application: str | None = None,
    theme: str | None = None,
    quick_wins_only: bool = False,
    index: AppIndex | None = None,
    tracking: dict[str, TrackingRecord] | None = None,
    lens: str | Lens | None = None,
) -> list[dict[str, Any]]:
    """Rank grouped findings; a workload lens (id or Lens) keeps its resource types and weights its pillars.
    Unknown lens ids raise ValueError."""
    lens = get_lens(lens)
    index = index or build_index(scan, profile)
    findings = scan.findings
    if lens:
        findings = [f for f in findings if lens.matches(f.resource_type, f.rule_id)]
    if pillar:
        findings = [f for f in findings if f.pillar.value.lower() == pillar.lower()]
    if application:
        app = profile.application(application)
        findings = [f for f in findings if app and app in index.apps_for(f.resource_id, f.resource_group)]
    if theme:
        findings = [f for f in findings if theme.lower() in (theme_for(f).id, theme_for(f).name.lower())]
    ranked = [item for group in build_groups(scan, index, findings) if (item := score_group(group, scan, profile, tracking, lens))]
    if quick_wins_only:
        ranked = [item for item in ranked if item["quick_win"]]
    ranked.sort(key=lambda item: (-item["score"], -item.get("monthly_savings", 0), item["recommendation"]))
    return ranked


def _counts(findings: list[Finding]) -> dict[str, dict[str, int]]:
    counts: dict[str, Counter] = defaultdict(Counter)
    for finding in findings:
        counts[finding.pillar.value][finding.severity.value] += 1
    return {pillar.value: dict(counts[pillar.value]) for pillar in PILLAR_ORDER if counts[pillar.value]}


def application_report(scan: ScanResult, profile: Profile, name: str | None = None, top_n: int = 5) -> dict[str, Any]:
    index = build_index(scan, profile)
    apps = profile.applications if name is None else [app for app in profile.applications if app.name.lower() == name.lower()]
    if name and not apps:
        return {"error": f"No application named {name!r}. Defined: {[a.name for a in profile.applications]}"}
    reports = []
    assigned: set[str] = set()
    for app in apps:
        findings = [f for f in scan.findings if app in index.apps_for(f.resource_id, f.resource_group)]
        assigned.update(f.id for f in findings)
        ranked = rank_recommendations(scan, profile, application=app.name, index=index)
        reports.append(
            {
                "application": app.name,
                "criticality": app.criticality.value,
                "description": app.description,
                **application_footprint(scan, index, app),
                "findings": len(findings),
                "findings_by_pillar": _counts(findings),
                "estimated_monthly_savings": round(sum(f.monthly_savings or 0 for f in findings), 2),
                "goal_conflicts": sorted({c["pillar"] for item in ranked for c in item["tradeoffs"]["conflicts_with_goals"]}),
                "top_recommendations": ranked[:top_n],
            }
        )
    result: dict[str, Any] = {"applications": reports}
    if name is None:
        if not profile.applications:
            result["note"] = "No applications are defined. Use discover_applications, then define_application."
        result["unassigned_findings"] = sum(1 for f in scan.findings if f.id not in assigned)
    return result


def architecture_insights(scan: ScanResult, profile: Profile, top_n: int = 3) -> list[dict[str, Any]]:
    index = build_index(scan, profile)
    active = set(profile.active_pillars())
    by_theme: dict[str, list[Finding]] = defaultdict(list)
    for finding in scan.findings:
        if finding.pillar in active:
            by_theme[theme_for(finding).id].append(finding)
    insights = []
    for theme_id, findings in by_theme.items():
        theme: Theme = THEMES_BY_ID[theme_id]
        ranked = [item for group in build_groups(scan, index, findings) if (item := score_group(group, scan, profile))]
        ranked.sort(key=lambda item: -item["score"])
        types = Counter(f.resource_type for f in findings if f.resource_type)
        apps = sorted({app.name for f in findings for app in index.apps_for(f.resource_id, f.resource_group)})
        conflicts = sorted({c["pillar"] for item in ranked for c in item["tradeoffs"]["conflicts_with_goals"]})
        resources = len({f.resource_id.lower() for f in findings})
        # Rank themes by their strongest recommendation, boosted by how widely the theme applies.
        score = (ranked[0]["score"] if ranked else 0) * (1 + min(math.log2(max(resources, 1)) / 5, 1.5))
        insights.append(
            {
                "theme": theme.name,
                "theme_id": theme.id,
                "score": round(score, 1),
                "findings": len(findings),
                "resources": resources,
                "recommendations": len(ranked),
                "findings_by_pillar": _counts(findings),
                "top_resource_types": [t for t, _ in types.most_common(5)],
                "applications": apps,
                "estimated_monthly_savings": round(sum(f.monthly_savings or 0 for f in findings), 2),
                "affected_resources_monthly_cost": _resource_cost(scan, findings),
                "typical_effort": theme.effort,
                "tradeoff": theme.tradeoff,
                "goal_conflicts": conflicts,
                "top_recommendations": [
                    {k: item[k] for k in ("recommendation", "pillar", "severity", "affected_resources", "score", "finding_ids")}
                    for item in ranked[:top_n]
                ],
            }
        )
    insights.sort(key=lambda insight: -insight["score"])
    return insights


def cost_target_progress(scan: ScanResult, profile: Profile) -> dict[str, Any] | None:
    target = profile.cost_reduction_target_percent
    if not target or not scan.cost or scan.cost.total <= 0:
        return None
    savings = sum(f.monthly_savings or 0 for f in scan.findings)
    identified = savings / scan.cost.total * 100
    return {
        "target_percent": target,
        "identified_percent": round(identified, 1),
        "identified_monthly_savings": round(savings, 2),
        "monthly_spend": scan.cost.total,
        "currency": scan.cost.currency,
        "gap_percent": round(max(target - identified, 0), 1),
    }
