"""Resource inventory used to scope rule queries and report coverage."""

from __future__ import annotations

from ..arm import ArmClient

INVENTORY_QUERY = "resources | summarize count() by type = tolower(type)"


async def collect_inventory(arm: ArmClient, subscription_ids: list[str]) -> dict[str, int]:
    rows = await arm.resource_graph(INVENTORY_QUERY, subscription_ids)
    return {str(row["type"]): int(row["count_"]) for row in rows if row.get("type")}
