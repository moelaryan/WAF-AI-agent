"""Resource inventory used to scope rule queries, map resources to applications, and report coverage."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from ..arm import ArmClient

COUNTS_QUERY = "resources | summarize count() by type = tolower(type), resourceGroup = tolower(resourceGroup)"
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
    for row in await arm.resource_graph(COUNTS_QUERY, subscription_ids, max_rows=50000):
        count = int(row.get("count_") or 0)
        if row.get("type"):
            types[str(row["type"])] += count
        if row.get("resourceGroup"):
            groups[str(row["resourceGroup"])] += count
    inventory.resource_types, inventory.resource_groups = dict(types), dict(groups)
    for query in (GROUP_TAGS_QUERY, RESOURCE_TAGS_QUERY):
        for row in await arm.resource_graph(query, subscription_ids, max_rows=MAX_TAGGED_RESOURCES):
            if tags := clean_tags(row.get("tags")):
                inventory.tags[str(row["id"])] = tags
    return inventory
