"""Which subscriptions the dashboard and agent identities can read, and how to grant what's missing.

The dashboard lists the subscriptions its own identity can see, then reads role assignments (Reader includes
Microsoft.Authorization/roleAssignments/read) to check that both identities have the read-only roles a scan
needs. It never assigns roles itself; it shows the commands for an owner to run.
"""

from __future__ import annotations

import asyncio
from typing import Any

from .arm import ArmClient, ArmError

SUBSCRIPTIONS_API = "2022-12-01"
ROLE_ASSIGNMENTS_API = "2022-04-01"
# Read-only roles a scan uses.
SCAN_ROLES = {
    "acdd72a7-3385-48ef-bd42-f606fba81ae7": "Reader",
    "39bc4728-0917-49c7-9d2c-d95423bc2eb4": "Security Reader",
    "72fafb9e-0641-4937-9268-a91bfd8191a3": "Cost Management Reader",
}
# Broader roles that already include everything a scan reads.
COVERING_ROLES = {"8e3af657-a8ff-443c-a75c-2fe8c4bcb635": "Owner", "b24988ac-6180-42a0-ab88-20f7382dd24c": "Contributor"}
CONCURRENCY = 5


async def list_subscriptions(arm: ArmClient) -> list[dict[str, Any]]:
    data = await arm.get(f"/subscriptions?api-version={SUBSCRIPTIONS_API}")
    return [
        {"subscription_id": s["subscriptionId"].lower(), "name": s.get("displayName", ""), "state": s.get("state", "")}
        for s in data.get("value") or []
        if s.get("subscriptionId")
    ]


def _covers(scope: str, subscription_id: str) -> bool:
    """Assignments at the subscription, a management group, or the root apply to the whole subscription."""
    scope = (scope or "").lower().rstrip("/")
    return scope in ("", f"/subscriptions/{subscription_id}") or scope.startswith("/providers/microsoft.management/managementgroups/")


async def principal_roles(arm: ArmClient, subscription_id: str, principal_id: str) -> set[str] | None:
    """Role definition IDs the principal has on the whole subscription; None if this identity can't read it."""
    url = (
        f"/subscriptions/{subscription_id}/providers/Microsoft.Authorization/roleAssignments"
        f"?api-version={ROLE_ASSIGNMENTS_API}&$filter=principalId eq '{principal_id}'"
    )
    try:
        data = await arm.get(url)
    except ArmError as exc:
        if exc.status_code in (401, 403, 404):
            return None
        raise
    return {
        str(item["properties"]["roleDefinitionId"]).rsplit("/", 1)[-1].lower()
        for item in data.get("value") or []
        if _covers(item.get("properties", {}).get("scope", ""), subscription_id)
    }


def missing_roles(roles: set[str] | None) -> list[str] | None:
    if roles is None:
        return None
    if roles & set(COVERING_ROLES):
        return []
    return [name for role_id, name in SCAN_ROLES.items() if role_id not in roles]


def grant_commands(subscription_id: str, principal_id: str, roles: list[str]) -> list[str]:
    return [
        f'az role assignment create --assignee-object-id {principal_id} --assignee-principal-type ServicePrincipal '
        f'--role "{role}" --scope /subscriptions/{subscription_id}'
        for role in roles
    ]


async def check_access(arm: ArmClient, subscription_id: str, principals: dict[str, str]) -> dict[str, Any]:
    """Access of each named identity (e.g. {'dashboard': id, 'agent': id}) to one subscription."""
    result: dict[str, Any] = {"subscription_id": subscription_id, "identities": {}, "commands": []}
    for label, principal_id in principals.items():
        if not principal_id:
            result["identities"][label] = {"status": "unknown", "missing": []}
            continue
        roles = await principal_roles(arm, subscription_id, principal_id)
        missing = missing_roles(roles)
        if missing is None:
            # The dashboard can't read the subscription, so it can't see anyone's roles there.
            missing = list(SCAN_ROLES.values())
            status = "no access" if label == "dashboard" else "unknown"
        else:
            status = "ready" if not missing else "missing roles"
        result["identities"][label] = {"status": status, "missing": missing}
        result["commands"] += grant_commands(subscription_id, principal_id, missing)
    result["ready"] = all(i["status"] == "ready" for i in result["identities"].values())
    return result


async def scope_report(arm: ArmClient, selected: list[str], principals: dict[str, str]) -> dict[str, Any]:
    """Visible subscriptions plus selected ones the dashboard can't see, each with both identities' access."""
    visible = await list_subscriptions(arm)
    known = {s["subscription_id"] for s in visible}
    rows = visible + [{"subscription_id": s, "name": "", "state": "Not visible to the dashboard"} for s in selected if s not in known]
    slots = asyncio.Semaphore(CONCURRENCY)

    async def one(row: dict[str, Any]) -> dict[str, Any]:
        async with slots:
            access = await check_access(arm, row["subscription_id"], principals)
        return {**row, "selected": row["subscription_id"] in selected, **access}

    return {"subscriptions": await asyncio.gather(*(one(row) for row in rows))}
