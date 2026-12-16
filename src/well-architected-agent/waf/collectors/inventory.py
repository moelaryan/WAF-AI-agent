"""Resource inventory used to scope rule queries, map resources to applications, and report coverage."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from ..arm import ArmClient

COUNTS_QUERY = """
resources
| summarize count() by subscriptionId = tolower(subscriptionId), resourceGroup = tolower(resourceGroup),
    type = tolower(type), location = tolower(location)
"""
LOCATIONS_QUERY = "resources | where isnotempty(location) | project id = tolower(id), location = tolower(location)"
MAX_LOCATED_RESOURCES = 50000
RESOURCE_TAGS_QUERY = """
resources
| where isnotnull(tags) and tostring(tags) != '{}'
| project id = tolower(id), tags
"""
GROUP_TAGS_QUERY = """
resourcecontainers
| where type =~ 'microsoft.resources/subscriptions/resourcegroups'
| where isnotnull(tags) and tostring(tags) != '{}'
| project id = tolower(id), tags
"""
MAX_TAGGED_RESOURCES = 20000
MAX_TAG_VALUE_LENGTH = 200


@dataclass
class Inventory:
    resource_types: dict[str, int] = field(default_factory=dict)  # lowercase ARM type -> count
    resource_groups: dict[str, int] = field(default_factory=dict)  # lowercase resource group -> count
    tags: dict[str, dict[str, str]] = field(default_factory=dict)  # lowercase resource or resource group ID -> tags
    locations: dict[str, str] = field(default_factory=dict)  # lowercase resource ID -> lowercase region
    # "subscription|resource group|type|region" -> count (all lowercase)
    counts: dict[str, int] = field(default_factory=dict)

    def filtered(self, regions: set[str]) -> "Inventory":
        """Counts limited to resources in the given regions (global and region-less resources are kept)."""
        if not regions:
            return self
        counts = {key: n for key, n in self.counts.items() if in_regions(key.rsplit("|", 1)[-1], regions)}
        types: dict[str, int] = defaultdict(int)
        groups: dict[str, int] = defaultdict(int)
        for key, n in counts.items():
            _, group, rtype, _ = key.split("|")
            types[rtype] += n
            if group:
                groups[group] += n
        return Inventory(dict(types), dict(groups), self.tags, self.locations, counts)

    def region_counts(self) -> dict[str, int]:
        regions: dict[str, int] = defaultdict(int)
        for key, n in self.counts.items():
            regions[key.rsplit("|", 1)[-1] or "global"] += n
        return dict(regions)


def in_regions(location: str, regions: set[str]) -> bool:
    """True when no region filter applies, or the location is in it; global and unknown locations always count."""
    location = (location or "").lower()
    return not regions or not location or location == "global" or location in regions


def clean_tags(tags: object) -> dict[str, str]:
    """Keep user tags; drop portal-internal 'hidden-*' tags and overly long values."""
    if not isinstance(tags, dict):
        return {}
    return {
        str(key): str(value)[:MAX_TAG_VALUE_LENGTH]
        for key, value in tags.items()
        if not str(key).lower().startswith("hidden-")
    }


async def collect_inventory(arm: ArmClient, subscription_ids: list[str]) -> Inventory:
    inventory = Inventory()
    types: dict[str, int] = defaultdict(int)
    groups: dict[str, int] = defaultdict(int)
    counts: dict[str, int] = defaultdict(int)
    for row in await arm.resource_graph(COUNTS_QUERY, subscription_ids, max_rows=50000):
        count = int(row.get("count_") or 0)
        if row.get("type"):
            types[str(row["type"])] += count
        if row.get("resourceGroup"):
            groups[str(row["resourceGroup"])] += count
        key = "|".join(str(row.get(name) or "").lower() for name in ("subscriptionId", "resourceGroup", "type", "location"))
        counts[key] += count
    inventory.resource_types, inventory.resource_groups, inventory.counts = dict(types), dict(groups), dict(counts)
    for row in await arm.resource_graph(LOCATIONS_QUERY, subscription_ids, max_rows=MAX_LOCATED_RESOURCES):
        if row.get("id"):
            inventory.locations[str(row["id"])] = str(row.get("location") or "")
    for query in (GROUP_TAGS_QUERY, RESOURCE_TAGS_QUERY):
        for row in await arm.resource_graph(query, subscription_ids, max_rows=MAX_TAGGED_RESOURCES):
            if tags := clean_tags(row.get("tags")):
                inventory.tags[str(row["id"])] = tags
    return inventory
