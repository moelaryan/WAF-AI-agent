"""Runtime configuration from environment variables."""

from __future__ import annotations

import os
import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .profile import Profile

_GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def subscription_ids_from_env() -> list[str]:
    """Subscriptions the agent is allowed to scan (WAF_SUBSCRIPTION_IDS, comma-separated GUIDs)."""
    raw = os.environ.get("WAF_SUBSCRIPTION_IDS", "")
    ids = [part.strip() for part in raw.replace(";", ",").split(",") if part.strip()]
    invalid = [value for value in ids if not _GUID.match(value)]
    if invalid:
        raise ValueError(f"WAF_SUBSCRIPTION_IDS contains values that aren't subscription GUIDs: {invalid}")
    return list(dict.fromkeys(ids))


def scan_scope(profile: "Profile") -> tuple[list[str], list[str]]:
    """Subscriptions and regions to scan: the profile's selection, falling back to WAF_SUBSCRIPTION_IDS when
    neither subscriptions nor management groups are selected. Management groups: scope_management_groups."""
    scope = profile.scope
    default = [] if scope.management_group_ids else subscription_ids_from_env()
    return (scope.subscription_ids or default), list(scope.regions)


def scope_management_groups(profile: "Profile") -> list[str]:
    """Management groups whose subscriptions scans also cover; resolved at scan time."""
    return list(profile.scope.management_group_ids)
