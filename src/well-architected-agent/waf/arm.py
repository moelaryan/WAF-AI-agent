"""Minimal async Azure Resource Manager client with throttling-aware retries."""

from __future__ import annotations

import asyncio
import logging
import random
import time
from typing import Any

import httpx
from azure.core.credentials import AccessToken, TokenCredential

logger = logging.getLogger(__name__)

ARM_ENDPOINT = "https://management.azure.com"
ARM_SCOPE = "https://management.azure.com/.default"
RESOURCE_GRAPH_API = "2022-10-01"
RETRYABLE_STATUS = {408, 429, 500, 502, 503, 504}
USER_AGENT = "azure-well-architected-agent/0.3"
MAX_RETRY_DELAY_S = 60.0


class ArmError(Exception):
    def __init__(self, status_code: int, message: str):
        super().__init__(f"HTTP {status_code}: {message}")
        self.status_code = status_code


def _parse_hms(value: str) -> float | None:
    """Parse ARG's 'hh:mm:ss' quota reset header."""
    try:
        hours, minutes, seconds = value.split(":")
        return int(hours) * 3600 + int(minutes) * 60 + float(seconds)
    except ValueError:
        return None


def retry_delay(headers: httpx.Headers, attempt: int) -> float:
    # ARM sends Retry-After; Cost Management sends several x-ms-ratelimit-*-retry-after headers (wait for the longest).
    waits = []
    for name, value in headers.items():
        if name.lower() == "retry-after" or name.lower().endswith("-retry-after"):
            try:
                waits.append(float(value))
            except ValueError:
                pass
    if waits:
        return min(max(waits) + random.uniform(0, 1), MAX_RETRY_DELAY_S)
    reset = headers.get("x-ms-user-quota-resets-after")
    if reset and (seconds := _parse_hms(reset)) is not None:
        return min(seconds + 0.5, MAX_RETRY_DELAY_S)
    return min(2 ** attempt * 2 + random.uniform(0, 1), MAX_RETRY_DELAY_S)


def _error_message(response: httpx.Response) -> str:
    try:
        error = response.json().get("error", {})
        details = error.get("details") or []
        detail = details[0].get("message", "") if details and isinstance(details[0], dict) else ""
        return " ".join(part for part in (error.get("code", ""), error.get("message", ""), detail) if part)[:500]
    except Exception:
        return response.text[:500]


class ArmClient:
    """Calls ARM REST APIs with a token credential.

    Resource Graph allows roughly 15 requests per 5 seconds per principal, so ARG calls go through a
    semaphore and honor the quota headers; every call retries on throttling and transient errors.
    """

    def __init__(
        self,
        credential: TokenCredential,
        *,
        max_retries: int = 5,
        timeout_s: float = 90.0,
        graph_concurrency: int = 3,
        transport: httpx.AsyncBaseTransport | None = None,
    ):
        self._credential = credential
        self._max_retries = max_retries
        self._client = httpx.AsyncClient(base_url=ARM_ENDPOINT, timeout=timeout_s, transport=transport)
        self._token: AccessToken | None = None
        self._token_lock = asyncio.Lock()
        self._graph_slots = asyncio.Semaphore(graph_concurrency)
        self._graph_not_before = 0.0

    async def __aenter__(self) -> "ArmClient":
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _headers(self) -> dict[str, str]:
        async with self._token_lock:
            if self._token is None or self._token.expires_on - 300 < time.time():
                self._token = await asyncio.to_thread(self._credential.get_token, ARM_SCOPE)
        return {"Authorization": f"Bearer {self._token.token}", "Content-Type": "application/json", "User-Agent": USER_AGENT}

    async def post(self, url: str, body: dict[str, Any], api_version: str | None = None) -> dict[str, Any]:
        return await self._request("POST", url, body, api_version)

    async def get(self, url: str, api_version: str | None = None) -> dict[str, Any]:
        return await self._request("GET", url, None, api_version)

    async def _request(self, method: str, url: str, body: dict[str, Any] | None, api_version: str | None) -> dict[str, Any]:
        params = {"api-version": api_version} if api_version and "api-version=" not in url else None
        for attempt in range(self._max_retries + 1):
            try:
                response = await self._client.request(method, url, params=params, json=body, headers=await self._headers())
            except httpx.TransportError as exc:
                if attempt == self._max_retries:
                    raise ArmError(0, f"transport error: {exc}") from exc
                await asyncio.sleep(retry_delay(httpx.Headers(), attempt))
                continue
            if response.status_code in RETRYABLE_STATUS and attempt < self._max_retries:
                delay = retry_delay(response.headers, attempt)
                logger.info("ARM %s returned %s; retrying in %.1fs", url, response.status_code, delay)
                await asyncio.sleep(delay)
                continue
            if response.is_error:
                raise ArmError(response.status_code, _error_message(response))
            self._track_graph_quota(url, response.headers)
            return response.json()
        raise ArmError(0, "retries exhausted")  # pragma: no cover

    def _track_graph_quota(self, url: str, headers: httpx.Headers) -> None:
        if "Microsoft.ResourceGraph" not in url or headers.get("x-ms-user-quota-remaining") != "0":
            return
        reset = _parse_hms(headers.get("x-ms-user-quota-resets-after", "")) or 5.0
        self._graph_not_before = max(self._graph_not_before, time.monotonic() + reset)

    async def resource_graph(
        self, query: str, subscription_ids: list[str], *, max_rows: int = 5000, management_groups: list[str] | None = None
    ) -> list[dict[str, Any]]:
        """Run an Azure Resource Graph query and follow pagination. With management_groups, the query covers the
        subscriptions under those groups instead of subscription_ids."""
        rows: list[dict[str, Any]] = []
        skip_token: str | None = None
        scope: dict[str, Any] = {"managementGroups": management_groups} if management_groups else {"subscriptions": subscription_ids}
        while True:
            options: dict[str, Any] = {"resultFormat": "objectArray", "$top": 1000}
            if skip_token:
                options["$skipToken"] = skip_token
            async with self._graph_slots:
                wait = self._graph_not_before - time.monotonic()
                if wait > 0:
                    await asyncio.sleep(wait)
                data = await self.post(
                    "/providers/Microsoft.ResourceGraph/resources",
                    {**scope, "query": query, "options": options},
                    RESOURCE_GRAPH_API,
                )
            rows.extend(data.get("data") or [])
            skip_token = data.get("$skipToken")
            if not skip_token or len(rows) >= max_rows:
                return rows[:max_rows]
