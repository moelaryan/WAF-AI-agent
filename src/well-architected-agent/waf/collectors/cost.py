"""Actual cost for the last 30 days from Azure Cost Management."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date, timedelta
from typing import Any

from ..arm import ArmClient
from ..models import CostItem, CostSummary, parse_resource_id

API_VERSION = "2023-11-01"
LOOKBACK_DAYS = 30
TOP_N = 15


@dataclass
class CostData:
    summary: CostSummary
    by_resource: dict[str, float]  # lowercase resource ID -> cost over the period
    failed: list[str] = field(default_factory=list)  # "subscription: error" for subscriptions without cost data


def query_body(start: date, end: date) -> dict[str, Any]:
    return {
        "type": "ActualCost",
        "timeframe": "Custom",
        "timePeriod": {"from": start.isoformat(), "to": end.isoformat()},
        "dataset": {
            "granularity": "None",
            "aggregation": {"totalCost": {"name": "Cost", "function": "Sum"}},
            "grouping": [{"type": "Dimension", "name": "ResourceId"}, {"type": "Dimension", "name": "ServiceName"}],
        },
    }


def _top(values: dict[str, float]) -> list[CostItem]:
    ranked = sorted(values.items(), key=lambda item: item[1], reverse=True)[:TOP_N]
    return [CostItem(name=name, cost=round(cost, 2)) for name, cost in ranked if cost > 0]


def summarize(rows: list[list[Any]], columns: list[str], start: date, end: date) -> CostData:
    index = {name.lower(): i for i, name in enumerate(columns)}
    cost_i = index.get("cost", index.get("pretaxcost", index.get("totalcost")))
    if cost_i is None:
        raise ValueError(f"cost column missing from Cost Management response: {columns}")
    resource_i, service_i, currency_i = index.get("resourceid"), index.get("servicename"), index.get("currency")

    by_resource: dict[str, float] = defaultdict(float)
    by_service: dict[str, float] = defaultdict(float)
    by_group: dict[str, float] = defaultdict(float)
    currency = ""
    total = 0.0
    for row in rows:
        cost = float(row[cost_i] or 0)
        total += cost
        resource_id = str(row[resource_i] or "") if resource_i is not None else ""
        by_resource[resource_id.lower()] += cost
        by_service[str(row[service_i] or "Other") if service_i is not None else "Other"] += cost
        by_group[parse_resource_id(resource_id)["resource_group"].lower() or "(no resource group)"] += cost
        if currency_i is not None and row[currency_i]:
            currency = str(row[currency_i])

    top_resources = {parse_resource_id(rid)["resource_name"] or rid: cost for rid, cost in by_resource.items() if rid}
    summary = CostSummary(
        currency=currency or "USD",
        period_start=start.isoformat(),
        period_end=end.isoformat(),
        total=round(total, 2),
        by_service=_top(by_service),
        by_resource_group=_top(by_group),
        top_resources=_top(top_resources),
    )
    return CostData(summary=summary, by_resource=dict(by_resource))


async def collect(arm: ArmClient, subscription_ids: list[str], today: date | None = None) -> CostData:
    end = today or date.today()
    start = end - timedelta(days=LOOKBACK_DAYS)
    body = query_body(start, end)
    rows: list[list[Any]] = []
    columns: list[str] = []
    failed: list[str] = []
    for subscription_id in subscription_ids:
        url: str | None = f"/subscriptions/{subscription_id}/providers/Microsoft.CostManagement/query"
        sub_rows: list[list[Any]] = []
        try:
            while url:
                data = await arm.post(url, body, API_VERSION)
                properties = data.get("properties") or {}
                columns = [column["name"] for column in properties.get("columns", [])] or columns
                sub_rows.extend(properties.get("rows") or [])
                url = properties.get("nextLink")
        except Exception as exc:
            # One subscription without cost data (new, or no access) shouldn't drop the others' costs.
            if len(subscription_ids) == 1:
                raise
            failed.append(f"{subscription_id}: {str(exc)[:160]}")
            continue
        rows.extend(sub_rows)
    if failed and len(failed) == len(subscription_ids):
        raise RuntimeError("; ".join(failed)[:500])
    result = summarize(rows, columns, start, end)
    result.failed = failed
    return result
