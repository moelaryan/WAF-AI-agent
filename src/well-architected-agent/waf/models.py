"""Normalized data model shared by all collectors."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Pillar(str, Enum):
    RELIABILITY = "Reliability"
    SECURITY = "Security"
    COST = "Cost Optimization"
    OPERATIONAL_EXCELLENCE = "Operational Excellence"
    PERFORMANCE = "Performance Efficiency"


class Severity(str, Enum):
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


SEVERITY_RANK = {Severity.HIGH: 3, Severity.MEDIUM: 2, Severity.LOW: 1}
PILLAR_ORDER = list(Pillar)


class Source(str, Enum):
    ADVISOR = "Azure Advisor"
    DEFENDER = "Microsoft Defender for Cloud"
    APRL = "Azure Proactive Resiliency Library"
    RULES = "WAF agent rules"
    METRICS = "Azure Monitor metrics"
    IAC = "PSRule for Azure"
    IAC_TERRAFORM = "Trivy"
    TOPOLOGY = "Topology analysis"


class Finding(BaseModel):
    id: str
    pillar: Pillar
    severity: Severity
    source: Source
    title: str
    description: str = ""
    recommendation: str = ""
    category: str = ""
    rule_id: str = ""
    resource_id: str = ""
    resource_name: str = ""
    resource_type: str = ""
    resource_group: str = ""
    subscription_id: str = ""
    location: str = ""
    monthly_savings: float | None = None
    monthly_cost: float | None = None
    currency: str | None = None
    learn_more_url: str = ""
    evidence: dict[str, Any] = Field(default_factory=dict)


class CollectorStatus(BaseModel):
    name: str
    ok: bool
    findings: int = 0
    duration_s: float = 0.0
    error: str | None = None
    notes: str | None = None


class CostItem(BaseModel):
    name: str
    cost: float


class CostSummary(BaseModel):
    currency: str
    period_start: str
    period_end: str
    total: float
    by_service: list[CostItem] = Field(default_factory=list)
    by_resource_group: list[CostItem] = Field(default_factory=list)
    top_resources: list[CostItem] = Field(default_factory=list)


class ScanResult(BaseModel):
    scan_id: str
    started_at: datetime
    completed_at: datetime
    subscription_ids: list[str]
    # Management groups the scan covered; their subscriptions are included in subscription_ids.
    management_group_ids: list[str] = Field(default_factory=list)
    # Regions the scan was limited to (lowercase); empty means all regions.
    regions: list[str] = Field(default_factory=list)
    resource_count: int = 0
    resource_types: dict[str, int] = Field(default_factory=dict)
    resource_groups: dict[str, int] = Field(default_factory=dict)
    # Resource counts per region before the region filter, so a scoped scan still lists every region.
    region_counts: dict[str, int] = Field(default_factory=dict)
    # "subscription|resource group|type|region" (lowercase) -> resource count, for application footprints.
    resource_inventory: dict[str, int] = Field(default_factory=dict)
    # Lowercase resource or resource group ID -> tags, -> cost over the cost period, and -> region.
    resource_tags: dict[str, dict[str, str]] = Field(default_factory=dict)
    resource_costs: dict[str, float] = Field(default_factory=dict)
    resource_locations: dict[str, str] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    collectors: list[CollectorStatus] = Field(default_factory=list)
    cost: CostSummary | None = None
    # Dependency graph from topology.to_stored: {"nodes": [{id, name, type, location, tier, ...}],
    # "edges": [{source, target (node indexes), kind, evidence}], "notes": [...]}; empty in older scans.
    topology: dict[str, Any] = Field(default_factory=dict)


def make_finding_id(source: Source, rule_id: str, resource_id: str) -> str:
    digest = hashlib.sha256(f"{source.value}|{rule_id}|{resource_id}".lower().encode()).hexdigest()[:12]
    return f"F-{digest}"


_RESOURCE_ID = re.compile(r"^/subscriptions/(?P<sub>[^/]+)(?:/resourcegroups/(?P<rg>[^/]+))?(?P<rest>/providers/.+)?$", re.IGNORECASE)


def parse_resource_id(resource_id: str) -> dict[str, str]:
    """Split an ARM resource ID into subscription, resource group, type, and name."""
    result = {"subscription_id": "", "resource_group": "", "resource_type": "", "resource_name": ""}
    match = _RESOURCE_ID.match((resource_id or "").strip().rstrip("/"))
    if not match:
        return result
    result["subscription_id"] = match.group("sub") or ""
    result["resource_group"] = match.group("rg") or ""
    rest = match.group("rest")
    if rest:
        # Use the last provider segment so nested IDs (".../providers/X/a/b/providers/Y/c/d") resolve to the innermost resource.
        tail = rest.split("/providers/")[-1].split("/")
        namespace, pairs = tail[0], tail[1:]
        types = pairs[0::2]
        names = pairs[1::2]
        if types and names:
            result["resource_type"] = "/".join([namespace, *types])
            result["resource_name"] = names[-1]
    elif result["resource_group"]:
        result["resource_type"] = "Microsoft.Resources/resourceGroups"
        result["resource_name"] = result["resource_group"]
    else:
        result["resource_type"] = "Microsoft.Resources/subscriptions"
        result["resource_name"] = result["subscription_id"]
    return result


_TAG = re.compile(r"<[^>]+>")
_SPACE = re.compile(r"[ \t]+")


def clean_text(value: Any, limit: int = 2000) -> str:
    """Strip HTML tags and entities, collapse whitespace, and cap length."""
    if value is None:
        return ""
    text = str(value).replace("<br/>", "\n").replace("<br>", "\n").replace("&emsp;", " ").replace("&nbsp;", " ")
    text = _TAG.sub("", text)
    text = "\n".join(_SPACE.sub(" ", line).strip() for line in text.splitlines())
    text = re.sub(r"\n{3,}", "\n\n", text).strip()
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def to_severity(value: Any, default: Severity = Severity.MEDIUM) -> Severity:
    text = str(value or "").strip().lower()
    if text in ("critical", "high"):
        return Severity.HIGH
    if text == "medium":
        return Severity.MEDIUM
    if text in ("low", "informational"):
        return Severity.LOW
    return default
