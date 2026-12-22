"""Which subscriptions the dashboard and agent identities can read, and how to grant what's missing.

The dashboard lists the subscriptions its own identity can see, then reads role assignments (Reader includes
Microsoft.Authorization/roleAssignments/read) to check that both identities have the read-only roles a scan
needs. It never assigns roles itself; it shows the commands for an owner to run.
"""

from __future__ import annotations

import asyncio
from typing import Any
from urllib.parse import quote

from .arm import ArmClient, ArmError

SUBSCRIPTIONS_API = "2022-12-01"
ROLE_ASSIGNMENTS_API = "2022-04-01"
MANAGEMENT_GROUPS_API = "2021-04-01"
MG_PREFIX = "/providers/microsoft.management/managementgroups/"
# Enabled subscriptions under the management groups in a Resource Graph query's scope.
MG_SUBSCRIPTIONS_QUERY = """
resourcecontainers
| where type =~ 'microsoft.resources/subscriptions'
| where tostring(properties.state) =~ 'Enabled'
| project subscriptionId, name
"""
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


def grant_commands(subscription_id: str, principal_id: str, roles: list[str], scope: str | None = None) -> list[str]:
    return [
        f'az role assignment create --assignee-object-id {principal_id} --assignee-principal-type ServicePrincipal '
        f'--role "{role}" --scope {scope or f"/subscriptions/{subscription_id}"}'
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


async def scope_report(
    arm: ArmClient, selected: list[str], principals: dict[str, str], management_groups: list[str] | None = None
) -> dict[str, Any]:
    """Visible subscriptions plus selected ones the dashboard can't see, each with both identities' access, and
    the selected management groups with their subscriptions and access."""
    visible = await list_subscriptions(arm)
    known = {s["subscription_id"] for s in visible}
    rows = visible + [{"subscription_id": s, "name": "", "state": "Not visible to the dashboard"} for s in selected if s not in known]
    slots = asyncio.Semaphore(CONCURRENCY)

    async def one(row: dict[str, Any]) -> dict[str, Any]:
        async with slots:
            access = await check_access(arm, row["subscription_id"], principals)
        return {**row, "selected": row["subscription_id"] in selected, **access}

    subscriptions, groups, available = await asyncio.gather(
        asyncio.gather(*(one(row) for row in rows)),
        asyncio.gather(*(check_management_group(arm, mg, principals) for mg in management_groups or [])),
        list_management_groups(arm),
    )
    return {"subscriptions": subscriptions, "management_groups": groups, "available_management_groups": available}


# ---------- Management groups ----------


def _mg_path(management_group_id: str) -> str:
    return f"/providers/Microsoft.Management/managementGroups/{quote(management_group_id, safe='')}"


async def list_management_groups(arm: ArmClient) -> list[dict[str, str]]:
    """Management groups the dashboard identity can see (none unless it has a role on one)."""
    try:
        data = await arm.get(f"/providers/Microsoft.Management/managementGroups?api-version={MANAGEMENT_GROUPS_API}")
    except ArmError as exc:
        if exc.status_code in (401, 403, 404):
            return []
        raise
    return [
        {"management_group_id": g["name"], "name": (g.get("properties") or {}).get("displayName", "")}
        for g in data.get("value") or []
        if g.get("name")
    ]


async def management_group_subscriptions(arm: ArmClient, management_group_id: str) -> list[dict[str, str]]:
    """Enabled subscriptions under the management group (all levels) that the caller can read."""
    rows = await arm.resource_graph(MG_SUBSCRIPTIONS_QUERY, [], management_groups=[management_group_id])
    return [
        {"subscription_id": str(r["subscriptionId"]).lower(), "name": str(r.get("name") or "")}
        for r in rows
        if r.get("subscriptionId")
    ]


async def resolve_management_groups(arm: ArmClient, management_group_ids: list[str]) -> tuple[dict[str, list[str]], list[str]]:
    """Subscription IDs per management group, and an error note per group that couldn't be resolved."""
    async def one(mg: str) -> list[str] | str:
        try:
            return [s["subscription_id"] for s in await management_group_subscriptions(arm, mg)]
        except ArmError as exc:
            return f"{mg}: {exc}"[:200]

    results = await asyncio.gather(*(one(mg) for mg in management_group_ids))
    resolved = {mg: r for mg, r in zip(management_group_ids, results) if isinstance(r, list)}
    return resolved, [r for r in results if isinstance(r, str)]


async def _mg_ancestors(arm: ArmClient, management_group_id: str) -> tuple[str, list[str]] | None:
    """Display name and ancestor group IDs; None if the dashboard can't read the group."""
    try:
        data = await arm.get(f"{_mg_path(management_group_id)}?api-version={MANAGEMENT_GROUPS_API}&$expand=path")
    except ArmError as exc:
        if exc.status_code in (401, 403, 404):
            return None
        raise
    properties = data.get("properties") or {}
    return properties.get("displayName", ""), [str(p.get("name", "")).lower() for p in properties.get("path") or [] if p.get("name")]


async def _mg_principal_roles(arm: ArmClient, management_group_id: str, ancestors: list[str], principal_id: str) -> set[str] | None:
    url = (
        f"{_mg_path(management_group_id)}/providers/Microsoft.Authorization/roleAssignments"
        f"?api-version={ROLE_ASSIGNMENTS_API}&$filter=principalId eq '{principal_id}'"
    )
    try:
        data = await arm.get(url)
    except ArmError as exc:
        if exc.status_code in (401, 403, 404):
            return None
        raise
    # The filter also returns assignments below the group; only the group itself, its ancestors, and the root cover it.
    covering = {"", "/"} | {f"{MG_PREFIX}{mg}" for mg in [management_group_id.lower(), *ancestors]}
    return {
        str(item["properties"]["roleDefinitionId"]).rsplit("/", 1)[-1].lower()
        for item in data.get("value") or []
        if str(item.get("properties", {}).get("scope", "")).lower().rstrip("/") in covering
    }


async def check_management_group(arm: ArmClient, management_group_id: str, principals: dict[str, str]) -> dict[str, Any]:
    """Access of each identity to a management group (roles assigned there are inherited by every subscription
    under it), plus the subscriptions under it that the dashboard can see."""
    result: dict[str, Any] = {"management_group_id": management_group_id, "name": "", "identities": {}, "commands": [], "subscriptions": []}
    info = await _mg_ancestors(arm, management_group_id)
    if info is not None:
        result["name"], ancestors = info
        try:
            result["subscriptions"] = await management_group_subscriptions(arm, management_group_id)
        except ArmError as exc:
            result["error"] = str(exc)[:300]
    scope = _mg_path(management_group_id)
    for label, principal_id in principals.items():
        if not principal_id:
            result["identities"][label] = {"status": "unknown", "missing": []}
            continue
        roles = None if info is None else await _mg_principal_roles(arm, management_group_id, ancestors, principal_id)
        missing = missing_roles(roles)
        if missing is None:
            missing = list(SCAN_ROLES.values())
            status = "no access" if label == "dashboard" else "unknown"
        else:
            status = "ready" if not missing else "missing roles"
        result["identities"][label] = {"status": status, "missing": missing}
        result["commands"] += grant_commands("", principal_id, missing, scope=scope)
    result["ready"] = all(i["status"] == "ready" for i in result["identities"].values())
    return result
