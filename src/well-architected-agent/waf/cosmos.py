"""Minimal async Azure Cosmos DB (NoSQL) REST client using Microsoft Entra ID tokens.

Uses the REST API directly so the agent doesn't need the Cosmos SDK. Supports point reads, upserts,
deletes, and single-partition queries, with retries on throttling.
"""

from __future__ import annotations

import asyncio
import json
import logging
import random
import time
from email.utils import formatdate
from typing import Any
from urllib.parse import quote, urlparse

import httpx
from azure.core.credentials import AccessToken, TokenCredential

logger = logging.getLogger(__name__)

API_VERSION = "2018-12-31"
RETRYABLE_STATUS = {408, 429, 449, 500, 503}
MAX_RETRIES = 6
MAX_RETRY_DELAY_S = 30.0


class CosmosError(Exception):
    def __init__(self, status_code: int, message: str):
        super().__init__(f"Cosmos DB HTTP {status_code}: {message}")
        self.status_code = status_code


def cosmos_retry_delay(headers: httpx.Headers, attempt: int) -> float:
    retry_ms = headers.get("x-ms-retry-after-ms")
    if retry_ms:
        try:
            return min(float(retry_ms) / 1000 + random.uniform(0, 0.2), MAX_RETRY_DELAY_S)
        except ValueError:
            pass
    return min(0.5 * 2**attempt + random.uniform(0, 0.5), MAX_RETRY_DELAY_S)


class CosmosClient:
    def __init__(
        self,
        endpoint: str,
        database: str,
        container: str,
        credential: TokenCredential,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        concurrency: int = 10,
    ):
        host = urlparse(endpoint).hostname or ""
        self._scope = f"https://{host}/.default"
        self._docs = f"/dbs/{quote(database)}/colls/{quote(container)}/docs"
        self._credential = credential
        self._client = httpx.AsyncClient(base_url=endpoint.rstrip("/"), timeout=60.0, transport=transport)
        self._token: AccessToken | None = None
        self._token_lock = asyncio.Lock()
        self.slots = asyncio.Semaphore(concurrency)

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _auth(self) -> str:
        async with self._token_lock:
            if self._token is None or self._token.expires_on - 300 < time.time():
                self._token = await asyncio.to_thread(self._credential.get_token, self._scope)
        return quote(f"type=aad&ver=1.0&sig={self._token.token}", safe="")

    async def _request(self, method: str, url: str, *, partition_key: str | None, headers: dict[str, str] | None = None,
                       body: Any = None) -> httpx.Response:
        for attempt in range(MAX_RETRIES + 1):
            request_headers = {
                "Authorization": await self._auth(),
                "x-ms-date": formatdate(usegmt=True),
                "x-ms-version": API_VERSION,
                **(headers or {}),
            }
            if partition_key is not None:
                request_headers["x-ms-documentdb-partitionkey"] = json.dumps([partition_key])
            content = json.dumps(body, default=str) if body is not None else None
            if content is not None:
                request_headers.setdefault("Content-Type", "application/json")
            try:
                async with self.slots:
                    response = await self._client.request(method, url, headers=request_headers, content=content)
            except httpx.TransportError as exc:
                if attempt == MAX_RETRIES:
                    raise CosmosError(0, f"transport error: {exc}") from exc
                await asyncio.sleep(cosmos_retry_delay(httpx.Headers(), attempt))
                continue
            if response.status_code in RETRYABLE_STATUS and attempt < MAX_RETRIES:
                await asyncio.sleep(cosmos_retry_delay(response.headers, attempt))
                continue
            return response
        raise CosmosError(0, "retries exhausted")  # pragma: no cover

    @staticmethod
    def _raise(response: httpx.Response) -> None:
        if response.is_error:
            try:
                message = response.json().get("message", "")[:300]
            except Exception:
                message = response.text[:300]
            raise CosmosError(response.status_code, message)

    async def read(self, item_id: str, partition_key: str) -> dict[str, Any] | None:
        response = await self._request("GET", f"{self._docs}/{quote(item_id, safe='')}", partition_key=partition_key)
        if response.status_code == 404:
            return None
        self._raise(response)
        return response.json()

    async def upsert(self, item: dict[str, Any], partition_key: str) -> None:
        response = await self._request(
            "POST", self._docs, partition_key=partition_key, headers={"x-ms-documentdb-is-upsert": "True"}, body=item
        )
        self._raise(response)

    async def delete(self, item_id: str, partition_key: str) -> None:
        response = await self._request("DELETE", f"{self._docs}/{quote(item_id, safe='')}", partition_key=partition_key)
        if response.status_code != 404:
            self._raise(response)

    async def query(self, query: str, partition_key: str, parameters: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        continuation: str | None = None
        while True:
            headers = {
                "x-ms-documentdb-isquery": "True",
                "Content-Type": "application/query+json",
                "x-ms-max-item-count": "1000",
            }
            if continuation:
                headers["x-ms-continuation"] = continuation
            response = await self._request(
                "POST", self._docs, partition_key=partition_key, headers=headers,
                body={"query": query, "parameters": parameters or []},
            )
            self._raise(response)
            items.extend(response.json().get("Documents", []))
            continuation = response.headers.get("x-ms-continuation")
            if not continuation:
                return items
