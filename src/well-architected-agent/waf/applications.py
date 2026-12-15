"""Map findings and resources to applications, and suggest application candidates."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Any

from .models import Finding, ScanResult
from .profile import CRITICALITY_WEIGHT, Application, Profile

APP_TAG_KEYS = ("application", "app", "app-name", "appname", "workload", "workload-name", "service", "solution", "project", "system")
SYSTEM_GROUP_PATTERNS = (
    r"^networkwatcherrg$",
    r"^defaultresourcegroup-",
    r"^cloud-shell-storage-",
    r"^mc_",
    r"^azurebackuprg",
    r"^dashboards$",
    r"^loganalyticsdefaultresources$",
    r"^ai_.+_managed$",
    r"^managed-",
)
MIN_GROUP_RESOURCES = 3


@dataclass
class AppIndex:
    """Resolves which applications a resource belongs to."""

    apps: list[Application]
    tags: dict[str, dict[str, str]]

    def __post_init__(self) -> None:
        self._groups = {app.name: {group.lower() for group in app.resource_groups} for app in self.apps}
        self._tags = {app.name: {k.lower(): v.lower() for k, v in app.tags.items()} for app in self.apps}

    @staticmethod
    def group_id(resource_id: str) -> str:
        parts = resource_id.lower().split("/")
        return "/".join(parts[:5]) if len(parts) >= 5 and parts[3] == "resourcegroups" else ""

    @staticmethod
    def group_name(resource_id: str) -> str:
        group = AppIndex.group_id(resource_id)
        return group.rsplit("/", 1)[-1] if group else ""

    def tag_match(self, app: Application, tags: dict[str, str]) -> bool:
        wanted = self._tags[app.name]
        if not wanted:
            return False
        lowered = {k.lower(): v.lower() for k, v in tags.items()}
        return any(key in lowered and value in ("*", lowered[key]) for key, value in wanted.items())

    def _tags_for(self, resource_id: str) -> dict[str, str]:
        rid = resource_id.lower()
        merged = dict(self.tags.get(self.group_id(rid), {}))
        merged.update(self.tags.get(rid, {}))
        return merged

    def apps_for(self, resource_id: str, resource_group: str = "") -> list[Application]:
        if not resource_id:
            return []
        group = (resource_group or self.group_name(resource_id)).lower()
        tags: dict[str, str] | None = None
        matched = []
        for app in self.apps:
            if group and group in self._groups[app.name]:
                matched.append(app)
                continue
            if self._tags[app.name]:
                tags = self._tags_for(resource_id) if tags is None else tags
                if self.tag_match(app, tags):
                    matched.append(app)
        return matched

    def criticality_weight(self, finding: Finding) -> float:
        apps = self.apps_for(finding.resource_id, finding.resource_group)
        return max((CRITICALITY_WEIGHT[app.criticality] for app in apps), default=1.0)


def build_index(scan: ScanResult, profile: Profile) -> AppIndex:
    return AppIndex(profile.applications, scan.resource_tags)


def application_footprint(scan: ScanResult, index: AppIndex, app: Application) -> dict[str, Any]:
    """Resource count and 30-day spend attributable to one application."""
    groups = {group.lower() for group in app.resource_groups}
    for rid, tags in scan.resource_tags.items():
        if rid.count("/") == 4 and index.tag_match(app, tags):
            groups.add(rid.rsplit("/", 1)[-1])
    resources = sum(scan.resource_groups.get(group, 0) for group in groups)
    resources += sum(
        1
        for rid, tags in scan.resource_tags.items()
        if rid.count("/") > 4 and index.group_name(rid) not in groups and index.tag_match(app, tags)
    )
    spend = sum(cost for rid, cost in scan.resource_costs.items() if app in index.apps_for(rid))
    return {"resources": resources, "spend_last_30_days": round(spend, 2), "resource_groups": sorted(groups)}


def _is_system_group(group: str) -> bool:
    return any(re.search(pattern, group) for pattern in SYSTEM_GROUP_PATTERNS)


def discover(scan: ScanResult, profile: Profile, limit: int = 25) -> dict[str, Any]:
    """Suggest application definitions from application-like tags and resource groups."""
    defined_groups = {group.lower() for app in profile.applications for group in app.resource_groups}
    findings_by_group: dict[str, Counter] = defaultdict(Counter)
    for finding in scan.findings:
        if finding.resource_group:
            findings_by_group[finding.resource_group.lower()][finding.severity.value] += 1

    tag_candidates: dict[tuple[str, str], int] = Counter()
    for rid, tags in scan.resource_tags.items():
        for key, value in tags.items():
            if key.lower() in APP_TAG_KEYS and value.strip():
                tag_candidates[(key, value)] += scan.resource_groups.get(rid.rsplit("/", 1)[-1], 1) if rid.count("/") == 4 else 1

    spend_by_group: dict[str, float] = defaultdict(float)
    for rid, cost in scan.resource_costs.items():
        if group := AppIndex.group_name(rid):
            spend_by_group[group] += cost

    groups = [
        {
            "resource_group": group,
            "resources": count,
            "findings": dict(findings_by_group.get(group, {})),
            "spend_last_30_days": round(spend_by_group.get(group, 0.0), 2),
            "already_defined": group in defined_groups,
        }
        for group, count in scan.resource_groups.items()
        if count >= MIN_GROUP_RESOURCES and not _is_system_group(group)
    ]
    groups.sort(key=lambda g: (-g["spend_last_30_days"], -g["resources"]))
    return {
        "defined_applications": [app.name for app in profile.applications],
        "tag_candidates": [
            {"tag": key, "value": value, "resources": count}
            for (key, value), count in tag_candidates.most_common(limit)
        ],
        "resource_group_candidates": groups[:limit],
        "note": "Suggestions only. Confirm names, scope, and criticality with the user before defining applications.",
    }
