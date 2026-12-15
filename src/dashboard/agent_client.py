"""Client for the hosted Well-Architected agent's Responses endpoint."""

from __future__ import annotations

import asyncio
import time
from typing import Any

import httpx
from azure.core.credentials import AccessToken, TokenCredential

SCOPE = "https://ai.azure.com/.default"
TIMEOUT_S = 600.0
# One-shot requests (remediation, IaC reviews) are retried when the model deployment is rate limited.
# Chat turns aren't, because a failed turn may already be recorded in the conversation.
RATE_LIMIT_RETRIES = 2
RATE_LIMIT_BACKOFF_S = 30.0


class AgentError(Exception):
    pass


def output_text(response: dict[str, Any]) -> str:
    parts = [
        content.get("text", "")
        for item in response.get("output", [])
        if item.get("type") == "message"
        for content in item.get("content", [])
        if content.get("type") == "output_text"
    ]
    return "\n\n".join(part for part in parts if part).strip()


class AgentClient:
    """Calls the agent through its dedicated endpoint, e.g.
    https://<account>.services.ai.azure.com/api/projects/<project>/agents/<name>/endpoint/protocols/openai/responses?api-version=v1
    """

    def __init__(self, responses_endpoint: str, credential: TokenCredential, transport: httpx.AsyncBaseTransport | None = None):
        base, _, _ = responses_endpoint.partition("/responses")
        if not base.endswith("/protocols/openai"):
            raise ValueError("Expected the agent's Responses endpoint (.../protocols/openai/responses?api-version=v1).")
        self._base = base
        self._credential = credential
        self._client = httpx.AsyncClient(timeout=TIMEOUT_S, transport=transport)
        self._token: AccessToken | None = None
        self._lock = asyncio.Lock()

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _headers(self) -> dict[str, str]:
        async with self._lock:
            if self._token is None or self._token.expires_on - 300 < time.time():
                self._token = await asyncio.to_thread(self._credential.get_token, SCOPE)
        return {"Authorization": f"Bearer {self._token.token}"}

    async def _post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        response = await self._client.post(f"{self._base}/{path}?api-version=v1", json=body, headers=await self._headers())
        if response.is_error:
            raise AgentError(f"Agent call failed with HTTP {response.status_code}: {response.text[:300]}")
        return response.json()

    async def create_conversation(self) -> str:
        return (await self._post("conversations", {}))["id"]

    async def respond(self, message: str, conversation_id: str | None = None) -> tuple[str, str | None]:
        body: dict[str, Any] = {"input": message}
        if conversation_id:
            body["conversation"] = conversation_id
        for attempt in range(RATE_LIMIT_RETRIES + 1):
            response = await self._post("responses", body)
            status = response.get("status")
            if status in (None, "completed"):
                break
            error = str(response.get("error") or "")
            if attempt < RATE_LIMIT_RETRIES and "rate limit" in error.lower() and not conversation_id:
                await asyncio.sleep(RATE_LIMIT_BACKOFF_S * (attempt + 1))
                continue
            raise AgentError(f"Agent response status: {status} {error[:500]}")
        conversation = response.get("conversation")
        return output_text(response), conversation.get("id") if isinstance(conversation, dict) else conversation_id
