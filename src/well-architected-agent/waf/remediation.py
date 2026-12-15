"""Evidence the model needs to write accurate remediation: live configuration and API version."""

from __future__ import annotations

import json
import re
from typing import Any

from .arm import ArmClient
from .models import Finding, ScanResult, parse_resource_id
from .themes import effects_for, effort_for, theme_for

PROVIDERS_API = "2021-04-01"
CONFIG_LIMIT_CHARS = 8000
MAX_AFFECTED = 25
READ_ONLY_HINT = re.compile(
    r"^(provisioningState|.*Time|.*Date|creationTime|timeCreated|primaryEndpoints|secondaryEndpoints|statusOf.*|uniqueId|"
    r"resourceGuid|vmId|instanceView|etag|.*Status|outboundIpAddresses|possibleOutboundIpAddresses|defaultHostName)$"
)
_api_versions: dict[str, tuple[str, list[str]] | None] = {}


def _trim(value: Any, depth: int = 0) -> Any:
    if depth > 6:
        return "…"
    if isinstance(value, dict):
        return {k: _trim(v, depth + 1) for k, v in value.items()}
    if isinstance(value, list):
        items = [_trim(v, depth + 1) for v in value[:15]]
        return items + [f"… {len(value) - 15} more"] if len(value) > 15 else items
    if isinstance(value, str) and len(value) > 300:
        return value[:300] + "…"
    return value


def trim_config(resource: dict[str, Any], limit: int = CONFIG_LIMIT_CHARS) -> dict[str, Any]:
    """Cap nesting, list, and string sizes, then drop the largest properties until it fits."""
    config = _trim(resource)
    properties = config.get("properties")
    while len(json.dumps(config, default=str)) > limit and isinstance(properties, dict):
        candidates = {k: len(json.dumps(v, default=str)) for k, v in properties.items() if not str(v).startswith("<omitted")}
        if not candidates:
            break
        largest = max(candidates, key=candidates.get)
        properties[largest] = f"<omitted: {candidates[largest]} characters>"
    return config


def read_only_properties(config: dict[str, Any]) -> list[str]:
    properties = config.get("properties")
    return sorted(k for k in properties if READ_ONLY_HINT.match(k)) if isinstance(properties, dict) else []


def _safe_id(resource_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9/._()\-]", "", resource_id)


async def api_versions(arm: ArmClient, subscription_id: str, resource_type: str) -> tuple[str, list[str]] | None:
    """Canonical 'Namespace/type' and its three newest stable API versions, newest first."""
    namespace, _, child = resource_type.partition("/")
    if not namespace or not child:
        return None
    key = resource_type.lower()
    if key not in _api_versions:
        data = await arm.get(f"/subscriptions/{subscription_id}/providers/{namespace}", PROVIDERS_API)
        found = None
        for entry in data.get("resourceTypes", []):
            if entry.get("resourceType", "").lower() == child.lower():
                versions = entry.get("apiVersions") or []
                stable = sorted((v for v in versions if "preview" not in v.lower()), reverse=True)
                if candidates := stable or sorted(versions, reverse=True):
                    found = (f"{data.get('namespace', namespace)}/{entry['resourceType']}", candidates[:3])
                break
        _api_versions[key] = found
    return _api_versions[key]


async def bicep_type(arm: ArmClient, subscription_id: str, resource_type: str) -> str | None:
    """'Namespace/type@apiVersion' with canonical casing and the newest stable API version."""
    found = await api_versions(arm, subscription_id, resource_type)
    return f"{found[0]}@{found[1][0]}" if found else None


async def current_configuration(arm: ArmClient, finding: Finding, subscription_ids: list[str]) -> dict[str, Any] | None:
    parts = parse_resource_id(finding.resource_id)
    if not parts["resource_name"] or parts["resource_type"].startswith("Microsoft.Resources/"):
        return None
    query = (
        f"resources | where id =~ '{_safe_id(finding.resource_id)}' "
        "| project id, name, type, location, kind, sku, zones, identity, tags, managedBy, extendedLocation, properties"
    )
    rows = await arm.resource_graph(query, subscription_ids, max_rows=1)
    if not rows:
        return None
    return trim_config({k: v for k, v in rows[0].items() if v not in (None, "", [], {})})


async def remediation_context(arm: ArmClient, scan: ScanResult, finding: Finding) -> dict[str, Any]:
    theme = theme_for(finding)
    effects = effects_for(finding, theme)
    effort, effort_basis = effort_for(finding, theme)
    same_issue = [f for f in scan.findings if f.source == finding.source and f.rule_id == finding.rule_id]
    context: dict[str, Any] = {
        "finding": finding.model_dump(mode="json", exclude_none=True),
        "theme": theme.name,
        "effort": effort,
        "effort_basis": effort_basis,
        "tradeoffs": {
            "improves": sorted(p.value for p, e in effects.items() if e > 0),
            "may_cost": sorted(p.value for p, e in effects.items() if e < 0),
            "note": theme.tradeoff,
        },
        "affected_resources_total": len(same_issue),
        "affected_resources": [
            {"name": f.resource_name, "resource_group": f.resource_group, "id": f.resource_id, "finding_id": f.id}
            for f in same_issue[:MAX_AFFECTED]
        ],
    }
    errors = []
    try:
        config = await current_configuration(arm, finding, scan.subscription_ids)
    except Exception as exc:
        config, errors = None, [f"configuration lookup failed: {str(exc)[:200]}"]
    if config:
        context["current_configuration"] = config
        context["likely_read_only_properties"] = read_only_properties(config)
        resource_type = str(config.get("type") or finding.resource_type)
        try:
            if found := await api_versions(arm, finding.subscription_id or scan.subscription_ids[0], resource_type):
                context["bicep_resource_type"] = f"{found[0]}@{found[1][0]}"
                context["recent_stable_api_versions"] = found[1]
        except Exception as exc:
            errors.append(f"API version lookup failed: {str(exc)[:200]}")
    else:
        context["current_configuration"] = None
        context["note"] = "No single ARM resource to read (subscription- or identity-level finding, or resource not found)."
    if errors:
        context["errors"] = errors
    return context
