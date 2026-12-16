"""Map findings and resources to applications, and suggest application candidates."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any

from .models import Finding, ScanResult, parse_resource_id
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
    locations: dict[str, str] = field(default_factory=dict)  # lowercase resource ID -> region

    def __post_init__(self) -> None:
        self._groups = {app.name: {group.lower() for group in app.resource_groups} for app in self.apps}
        self._tags = {app.name: {k.lower(): v.lower() for k, v in app.tags.items()} for app in self.apps}
        self._subs = {app.name: set(app.subscriptions) for app in self.apps}
        self._regions = {app.name: set(app.regions) for app in self.apps}
        self._types = {app.name: set(app.resource_types) for app in self.apps}

    def selects(self, app: Application, subscription: str, group: str, rtype: str, location: str, tagged: bool = False) -> bool:
        """Resource groups, tags, and subscriptions select resources; regions and resource types narrow the selection.
        An application with only regions or types selects every resource that matches them."""
        name = app.name
        if self._groups[name] or self._tags[name] or self._subs[name]:
            if not (tagged or group in self._groups[name] or subscription in self._subs[name]):
                return False
        if self._regions[name] and location not in self._regions[name]:
            return False
        return not self._types[name] or rtype in self._types[name]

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
        if not resource_id or not self.apps:
            return []
        rid = resource_id.lower()
        parts = parse_resource_id(rid)
        group = (resource_group or parts["resource_group"]).lower()
        location = self.locations.get(rid, "")
        tags: dict[str, str] | None = None
        matched = []
        for app in self.apps:
            tagged = False
            if self._tags[app.name]:
                tags = self._tags_for(rid) if tags is None else tags
                tagged = self.tag_match(app, tags)
            if self.selects(app, parts["subscription_id"], group, parts["resource_type"], location, tagged):
                matched.append(app)
        return matched

    def criticality_weight(self, finding: Finding) -> float:
        apps = self.apps_for(finding.resource_id, finding.resource_group)
        return max((CRITICALITY_WEIGHT[app.criticality] for app in apps), default=1.0)


def build_index(scan: ScanResult, profile: Profile) -> AppIndex:
    return AppIndex(profile.applications, scan.resource_tags, scan.resource_locations)


def application_footprint(scan: ScanResult, index: AppIndex, app: Application) -> dict[str, Any]:
    """Resource count and 30-day spend attributable to one application."""
    spend = sum(cost for rid, cost in scan.resource_costs.items() if app in index.apps_for(rid))
    if scan.resource_inventory:
        tagged_groups = {rid.rsplit("/", 1)[-1] for rid, tags in scan.resource_tags.items() if rid.count("/") == 4 and index.tag_match(app, tags)}
        resources, groups = 0, set()
        for key, count in scan.resource_inventory.items():
            subscription, group, rtype, location = key.split("|")
            if index.selects(app, subscription, group, rtype, location, tagged=group in tagged_groups):
                resources += count
                groups.add(group)
        # Resources tagged individually, in groups the application doesn't otherwise include.
        for rid, tags in scan.resource_tags.items():
            if rid.count("/") <= 4 or not index.tag_match(app, tags):
                continue
            parts = parse_resource_id(rid)
            location = index.locations.get(rid, "")
            row_selected = index.selects(app, parts["subscription_id"], parts["resource_group"], parts["resource_type"], location,
                                         tagged=parts["resource_group"] in tagged_groups)
            if not row_selected and index.selects(app, parts["subscription_id"], parts["resource_group"], parts["resource_type"], location, tagged=True):
                resources += 1
                groups.add(parts["resource_group"])
        return {"resources": resources, "spend_last_30_days": round(spend, 2), "resource_groups": sorted(g for g in groups if g)}
    # Scans from before per-region inventory: resource groups and tags only.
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
