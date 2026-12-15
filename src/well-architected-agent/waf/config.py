"""Runtime configuration from environment variables."""

from __future__ import annotations

import os
import re

_GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def subscription_ids_from_env() -> list[str]:
    """Subscriptions the agent is allowed to scan (WAF_SUBSCRIPTION_IDS, comma-separated GUIDs)."""
    raw = os.environ.get("WAF_SUBSCRIPTION_IDS", "")
    ids = [part.strip() for part in raw.replace(";", ",").split(",") if part.strip()]
    invalid = [value for value in ids if not _GUID.match(value)]
    if invalid:
        raise ValueError(f"WAF_SUBSCRIPTION_IDS contains values that aren't subscription GUIDs: {invalid}")
    return list(dict.fromkeys(ids))
