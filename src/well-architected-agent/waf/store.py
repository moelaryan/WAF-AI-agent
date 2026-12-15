"""Storage for scans, the goal profile, and generated remediation.

Two backends share one async interface:
- FileStore (default): JSON files under WAF_DATA_DIR or ~/.waf; used for local development.
- CosmosStore (when WAF_COSMOS_ENDPOINT is set): shared by the hosted agent, dashboard, and scheduled scans.

A profile.json deployed next to main.py seeds the profile when the store has none.
"""

from __future__ import annotations

import asyncio
import json
import os
import time
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from .models import Finding, ScanResult
from .profile import Profile
from .scanner import sort_key

KEEP_SCANS = 5
BUNDLED_PROFILE = Path(__file__).resolve().parent.parent / "profile.json"
SCAN_TTL_S = 30 * 24 * 3600
INDEX_TTL_S = 180 * 24 * 3600
MAP_CHUNK = 2000
_MAPS = ("resource_tags", "resource_costs")


def data_dir() -> Path:
    return Path(os.environ.get("WAF_DATA_DIR") or Path.home() / ".waf")


def scan_index_entry(scan: ScanResult) -> dict[str, Any]:
    """Small per-scan record for history and trends."""
    by_pillar: dict[str, int] = {}
    for finding in scan.findings:
        by_pillar[finding.pillar.value] = by_pillar.get(finding.pillar.value, 0) + 1
    return {
        "scan_id": scan.scan_id,
        "completed_at": scan.completed_at.isoformat(),
        "subscription_ids": scan.subscription_ids,
        "resources": scan.resource_count,
        "findings": len(scan.findings),
        "high": sum(1 for f in scan.findings if f.severity.value == "High"),
        "findings_by_pillar": by_pillar,
        "monthly_savings": round(sum(f.monthly_savings or 0 for f in scan.findings), 2),
        "spend_last_30_days": scan.cost.total if scan.cost else None,
    }


def _bundled_profile(bundled: Path | None) -> Profile | None:
    path = bundled or BUNDLED_PROFILE
    return Profile.model_validate_json(path.read_text(encoding="utf-8")) if path.exists() else None


class Store(ABC):
    @abstractmethod
    async def save_scan(self, scan: ScanResult) -> str: ...

    @abstractmethod
    async def latest_scan_id(self) -> str | None: ...

    @abstractmethod
    async def load_scan(self, scan_id: str) -> ScanResult | None: ...

    @abstractmethod
    async def list_scans(self, limit: int = 30) -> list[dict[str, Any]]: ...

    @abstractmethod
    async def read_profile(self) -> Profile | None: ...

    @abstractmethod
    async def save_profile(self, profile: Profile) -> None: ...

    @abstractmethod
    async def get_remediation(self, finding_id: str) -> dict[str, Any] | None: ...

    @abstractmethod
    async def save_remediation(self, finding_id: str, record: dict[str, Any]) -> None: ...

    async def load_latest(self) -> ScanResult | None:
        scan_id = await self.latest_scan_id()
        return await self.load_scan(scan_id) if scan_id else None

    async def load_profile(self, bundled: Path | None = None) -> Profile:
        """Stored profile first, then the profile deployed with the agent (saved as the seed), then defaults."""
        if (profile := await self.read_profile()) is not None:
            return profile
        if (seed := _bundled_profile(bundled)) is not None:
            await self.save_profile(seed)
            return seed
        return Profile()

    async def aclose(self) -> None:
        return None


class FileStore(Store):
    def __init__(self, directory: Path | None = None):
        self.directory = directory or data_dir()

    @property
    def _scans(self) -> Path:
        return self.directory / "scans"

    def _write(self, path: Path, payload: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(payload, encoding="utf-8")

    async def save_scan(self, scan: ScanResult) -> str:
        payload = scan.model_dump_json()
        path = self._scans / f"{scan.scan_id}.json"
        self._write(path, payload)
        self._write(self._scans / "latest.json", payload)
        for old in sorted(self._scans.glob("scan-*.json"))[:-KEEP_SCANS]:
            old.unlink(missing_ok=True)
        return str(path)

    async def latest_scan_id(self) -> str | None:
        path = self._scans / "latest.json"
        if not path.exists():
            return None
        return json.loads(path.read_text(encoding="utf-8")).get("scan_id")

    async def load_scan(self, scan_id: str) -> ScanResult | None:
        for path in (self._scans / f"{scan_id}.json", self._scans / "latest.json"):
            if path.exists():
                scan = ScanResult.model_validate_json(path.read_text(encoding="utf-8"))
                if scan.scan_id == scan_id:
                    return scan
        return None

    async def list_scans(self, limit: int = 30) -> list[dict[str, Any]]:
        scans = [ScanResult.model_validate_json(p.read_text(encoding="utf-8")) for p in sorted(self._scans.glob("scan-*.json"))]
        return [scan_index_entry(s) for s in reversed(scans)][:limit]

    async def read_profile(self) -> Profile | None:
        path = self.directory / "profile.json"
        return Profile.model_validate_json(path.read_text(encoding="utf-8")) if path.exists() else None

    async def save_profile(self, profile: Profile) -> None:
        self._write(self.directory / "profile.json", profile.model_dump_json(indent=2))

    async def get_remediation(self, finding_id: str) -> dict[str, Any] | None:
        path = self.directory / "remediation" / f"{finding_id}.json"
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None

    async def save_remediation(self, finding_id: str, record: dict[str, Any]) -> None:
        self._write(self.directory / "remediation" / f"{finding_id}.json", json.dumps(record, default=str))


class CosmosStore(Store):
    """One container (partition key /pk): scan data in 'scan:<id>' partitions, plus 'state', 'scans', 'remediation'."""

    def __init__(self, client: Any):
        self.client = client

    async def aclose(self) -> None:
        await self.client.aclose()

    async def save_scan(self, scan: ScanResult) -> str:
        pk = f"scan:{scan.scan_id}"
        header = scan.model_dump(mode="json", exclude={"findings", *_MAPS})
        items: list[dict[str, Any]] = [{"id": "header", "type": "scan", **header}]
        items += [{"id": f.id, "type": "finding", "data": f.model_dump(mode="json")} for f in scan.findings]
        for name in _MAPS:
            entries = list(getattr(scan, name).items())
            for start in range(0, len(entries), MAP_CHUNK):
                items.append({"id": f"{name}-{start // MAP_CHUNK}", "type": name, "data": dict(entries[start : start + MAP_CHUNK])})
        await asyncio.gather(*(self.client.upsert({**item, "pk": pk, "ttl": SCAN_TTL_S}, pk) for item in items))
        await self.client.upsert({"id": scan.scan_id, "pk": "scans", "ttl": INDEX_TTL_S, **scan_index_entry(scan)}, "scans")
        # Point readers at the new scan only after all of its items are written.
        await self.client.upsert(
            {"id": "latest-scan", "pk": "state", "scan_id": scan.scan_id, "completed_at": scan.completed_at.isoformat()}, "state"
        )
        return pk

    async def latest_scan_id(self) -> str | None:
        item = await self.client.read("latest-scan", "state")
        return item.get("scan_id") if item else None

    async def load_scan(self, scan_id: str) -> ScanResult | None:
        items = await self.client.query("SELECT * FROM c", f"scan:{scan_id}")
        header = next((item for item in items if item.get("type") == "scan"), None)
        if header is None:
            return None
        fields = {k: v for k, v in header.items() if not k.startswith("_") and k not in ("id", "pk", "type", "ttl")}
        maps: dict[str, dict[str, Any]] = {name: {} for name in _MAPS}
        findings = []
        for item in items:
            if item.get("type") == "finding":
                findings.append(Finding.model_validate(item["data"]))
            elif item.get("type") in maps:
                maps[item["type"]].update(item.get("data") or {})
        scan = ScanResult.model_validate({**fields, **maps})
        # Findings were saved in ranked order but Cosmos returns them unordered.
        scan.findings = sorted(findings, key=sort_key)
        return scan

    async def list_scans(self, limit: int = 30) -> list[dict[str, Any]]:
        items = await self.client.query("SELECT * FROM c", "scans")
        entries = [{k: v for k, v in item.items() if not k.startswith("_") and k not in ("id", "pk", "ttl")} for item in items]
        return sorted(entries, key=lambda e: e["completed_at"], reverse=True)[:limit]

    async def read_profile(self) -> Profile | None:
        item = await self.client.read("profile", "state")
        return Profile.model_validate(item["profile"]) if item else None

    async def save_profile(self, profile: Profile) -> None:
        await self.client.upsert({"id": "profile", "pk": "state", "profile": profile.model_dump(mode="json")}, "state")

    async def get_remediation(self, finding_id: str) -> dict[str, Any] | None:
        item = await self.client.read(finding_id, "remediation")
        return {k: v for k, v in item.items() if not k.startswith("_") and k not in ("id", "pk", "ttl")} if item else None

    async def save_remediation(self, finding_id: str, record: dict[str, Any]) -> None:
        await self.client.upsert({"id": finding_id, "pk": "remediation", "ttl": SCAN_TTL_S, **record}, "remediation")


class ApiStore(Store):
    """Store accessed through the dashboard's API (/api/store/...) with Entra access tokens.

    Used by the hosted agent: Cosmos DB is reachable only privately from the dashboard's network.
    """

    def __init__(self, base_url: str, scope: str, credential: Any, transport: Any = None):
        self._client = httpx.AsyncClient(base_url=base_url.rstrip("/"), timeout=120.0, transport=transport)
        self._scope = scope
        self._credential = credential
        self._token: Any = None

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _headers(self) -> dict[str, str]:
        if self._token is None or self._token.expires_on - 300 < time.time():
            self._token = await asyncio.to_thread(self._credential.get_token, self._scope)
        # The custom header satisfies the dashboard's cross-site request check for state-changing calls.
        return {"Authorization": f"Bearer {self._token.token}", "X-WAF-Client": "dashboard"}

    async def _call(self, method: str, path: str, *, content: str | None = None, params: dict | None = None) -> Any:
        headers = await self._headers()
        if content is not None:
            headers["Content-Type"] = "application/json"
        for attempt in range(4):
            try:
                response = await self._client.request(method, path, content=content, params=params, headers=headers)
            except httpx.TransportError:
                if attempt == 3:
                    raise
                await asyncio.sleep(2 * (attempt + 1))
                continue
            if response.status_code in (429, 502, 503, 504) and attempt < 3:
                await asyncio.sleep(2 * (attempt + 1))
                continue
            if response.status_code == 404:
                return None
            if response.is_error:
                raise RuntimeError(f"Store API {method} {path} failed with HTTP {response.status_code}: {response.text[:300]}")
            return response.json() if response.content else None
        return None  # pragma: no cover

    async def save_scan(self, scan: ScanResult) -> str:
        await self._call("POST", "/api/store/scans", content=scan.model_dump_json())
        return f"{self._client.base_url}/api/store/scans/{scan.scan_id}"

    async def latest_scan_id(self) -> str | None:
        result = await self._call("GET", "/api/store/latest")
        return result.get("scan_id") if result else None

    async def load_scan(self, scan_id: str) -> ScanResult | None:
        result = await self._call("GET", f"/api/store/scans/{scan_id}")
        return ScanResult.model_validate(result) if result else None

    async def list_scans(self, limit: int = 30) -> list[dict[str, Any]]:
        return await self._call("GET", "/api/store/scans", params={"limit": limit}) or []

    async def read_profile(self) -> Profile | None:
        result = await self._call("GET", "/api/store/profile")
        return Profile.model_validate(result) if result else None

    async def save_profile(self, profile: Profile) -> None:
        await self._call("PUT", "/api/store/profile", content=profile.model_dump_json())

    async def get_remediation(self, finding_id: str) -> dict[str, Any] | None:
        return await self._call("GET", f"/api/store/remediation/{finding_id}")

    async def save_remediation(self, finding_id: str, record: dict[str, Any]) -> None:
        await self._call("PUT", f"/api/store/remediation/{finding_id}", content=json.dumps(record, default=str))


def create_store(credential: Any = None) -> Store:
    """The dashboard API when WAF_STORE_URL is set, Cosmos DB when WAF_COSMOS_ENDPOINT is set, otherwise local files."""
    store_url = os.environ.get("WAF_STORE_URL")
    endpoint = os.environ.get("WAF_COSMOS_ENDPOINT")
    if not store_url and not endpoint:
        return FileStore()
    if credential is None:
        from azure.identity import DefaultAzureCredential

        credential = DefaultAzureCredential()
    if store_url:
        scope = os.environ.get("WAF_STORE_SCOPE")
        if not scope:
            raise ValueError("WAF_STORE_SCOPE (api://<dashboard-client-id>/.default) is required with WAF_STORE_URL.")
        return ApiStore(store_url, scope, credential)
    from .cosmos import CosmosClient

    client = CosmosClient(
        endpoint,
        os.environ.get("WAF_COSMOS_DATABASE", "waf"),
        os.environ.get("WAF_COSMOS_CONTAINER", "waf"),
        credential,
    )
    return CosmosStore(client)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
