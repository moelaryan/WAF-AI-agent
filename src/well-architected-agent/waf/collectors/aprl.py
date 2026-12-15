"""Azure Proactive Resiliency Library (APRL) Resource Graph checks.

Rules are bundled in rules/aprl_rules.json (see scripts/sync_aprl.py). Rules backed by an Advisor
recommendation type are skipped because the Advisor collector already reports them.
"""

from __future__ import annotations

import asyncio
import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from ..arm import ArmClient
from ..models import Finding, Pillar, Source, clean_text, make_finding_id, parse_resource_id, to_severity
from . import CollectorOutput, ScanContext

RULES_FILE = Path(__file__).resolve().parent.parent / "rules" / "aprl_rules.json"

# APRL is reliability guidance; its controls also map naturally onto other Well-Architected pillars.
CONTROL_TO_PILLAR = {
    "scalability": Pillar.PERFORMANCE,
    "monitoringandalerting": Pillar.OPERATIONAL_EXCELLENCE,
    "serviceupgradeandretirement": Pillar.OPERATIONAL_EXCELLENCE,
    "governance": Pillar.OPERATIONAL_EXCELLENCE,
}

_RESERVED_COLUMNS = {"recommendationid", "name", "id", "tags"}


@lru_cache(maxsize=1)
def load_rules() -> tuple[dict[str, Any], list[dict[str, Any]]]:
    bundle = json.loads(RULES_FILE.read_text(encoding="utf-8"))
    return bundle.get("source", {}), bundle.get("rules", [])


def applicable_rules(rules: list[dict[str, Any]], resource_types: dict[str, int]) -> list[dict[str, Any]]:
    return [
        rule
        for rule in rules
        if not rule.get("advisor_recommendation_type_id") and rule.get("resource_type", "").lower() in resource_types
    ]


def to_finding(rule: dict[str, Any], row: dict[str, Any]) -> Finding:
    resource_id = str(row.get("id") or "")
    parts = parse_resource_id(resource_id)
    control = str(rule.get("control", ""))
    links = rule.get("learn_more") or []
    recommendation = clean_text(rule.get("long_description"), 1200)
    if rule.get("potential_benefits"):
        recommendation += f"\nPotential benefits: {rule['potential_benefits']}"
    evidence = {
        key: value
        for key, value in row.items()
        if key.lower() not in _RESERVED_COLUMNS and value not in (None, "", [], {})
    }
    return Finding(
        id=make_finding_id(Source.APRL, rule["guid"], resource_id),
        pillar=CONTROL_TO_PILLAR.get(control.lower(), Pillar.RELIABILITY),
        severity=to_severity(rule.get("impact")),
        source=Source.APRL,
        title=clean_text(rule.get("description"), 300),
        description=clean_text(rule.get("long_description"), 600),
        recommendation=recommendation,
        category=control,
        rule_id=rule["guid"],
        resource_id=resource_id,
        resource_name=str(row.get("name") or parts["resource_name"]),
        resource_type=parts["resource_type"] or rule.get("resource_type", ""),
        resource_group=parts["resource_group"],
        subscription_id=parts["subscription_id"],
        learn_more_url=links[0]["url"] if links else "",
        evidence=evidence,
    )


async def collect(arm: ArmClient, ctx: ScanContext) -> CollectorOutput:
    source, rules = load_rules()
    selected = applicable_rules(rules, ctx.resource_types)

    async def run(rule: dict[str, Any]) -> list[Finding]:
        rows = await arm.resource_graph(rule["query"], ctx.subscription_ids)
        return [to_finding(rule, row) for row in rows if row.get("id")]

    results = await asyncio.gather(*(run(rule) for rule in selected), return_exceptions=True)
    findings: list[Finding] = []
    failures: list[str] = []
    for rule, result in zip(selected, results):
        if isinstance(result, BaseException):
            failures.append(f"{rule['guid']}: {result}")
        else:
            findings.extend(result)
    notes = f"Ran {len(selected) - len(failures)}/{len(selected)} APRL rules (APRL commit {str(source.get('commit', ''))[:7]})."
    if failures:
        notes += f" {len(failures)} failed, e.g. {failures[0][:200]}"
    return CollectorOutput(findings, notes)
