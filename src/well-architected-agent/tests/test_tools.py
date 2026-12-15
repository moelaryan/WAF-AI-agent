import asyncio
import json
import os
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock
from urllib.parse import unquote

import httpx
from azure.core.credentials import AccessToken

from waf import config, cosmos, store, tools
from waf.models import CostSummary, Finding, Pillar, ScanResult, Severity, Source
from waf.profile import Application, Profile
from waf.store import CosmosStore, FileStore

SUB = "00000000-0000-0000-0000-000000000001"


def sample_scan(scan_id: str = "scan-20260101-000000", count: int = 60) -> ScanResult:
    now = datetime.now(timezone.utc)
    findings = [
        Finding(id=f"F-{i:012x}", pillar=Pillar.RELIABILITY, severity=Severity.HIGH if i % 2 else Severity.LOW,
                source=Source.ADVISOR, title="Zone redundancy", rule_id="r1",
                resource_id=f"/subscriptions/{SUB}/resourceGroups/rg/providers/A.B/c/n{i}", resource_name=f"n{i}", resource_group="rg")
        for i in range(count)
    ]
    return ScanResult(scan_id=scan_id, started_at=now, completed_at=now, subscription_ids=[SUB], findings=findings,
                      resource_groups={"rg": count}, resource_tags={f"/x/{i}": {"app": "a"} for i in range(5)},
                      resource_costs={f"/x/{i}": float(i) for i in range(5)},
                      cost=CostSummary(currency="USD", period_start="a", period_end="b", total=10.0))


def run(coro):
    return asyncio.run(coro)


class ConfigTests(unittest.TestCase):
    def test_parses_and_validates(self):
        with mock.patch.dict(os.environ, {"WAF_SUBSCRIPTION_IDS": f" {SUB} ;{SUB},"}):
            self.assertEqual(config.subscription_ids_from_env(), [SUB])
        with mock.patch.dict(os.environ, {"WAF_SUBSCRIPTION_IDS": "my-sub"}):
            with self.assertRaises(ValueError):
                config.subscription_ids_from_env()
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(config.subscription_ids_from_env(), [])


class FileStoreTests(unittest.TestCase):
    def test_round_trip_and_retention(self):
        with tempfile.TemporaryDirectory() as tmp:
            file_store = FileStore(Path(tmp))
            self.assertIsNone(run(file_store.load_latest()))
            for minute in range(store.KEEP_SCANS + 2):
                run(file_store.save_scan(sample_scan(f"scan-20260101-00{minute:02d}00")))
            latest = run(file_store.load_latest())
            self.assertEqual(latest.scan_id, "scan-20260101-000600")
            self.assertEqual(len(list((Path(tmp) / "scans").glob("scan-*.json"))), store.KEEP_SCANS)
            self.assertEqual(run(file_store.list_scans())[0]["scan_id"], latest.scan_id)
            run(file_store.save_remediation("F-1", {"markdown": "x"}))
            self.assertEqual(run(file_store.get_remediation("F-1"))["markdown"], "x")
            self.assertIsNone(run(file_store.get_remediation("F-2")))

    def test_create_store_uses_files_without_cosmos(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"WAF_DATA_DIR": tmp}, clear=True):
            created = store.create_store()
            self.assertIsInstance(created, FileStore)
            self.assertEqual(created.directory, Path(tmp))


class FakeCosmos:
    """In-memory stand-in for CosmosClient."""

    def __init__(self):
        self.items: dict[tuple[str, str], dict] = {}
        self.writes: list[tuple[str, str]] = []

    async def read(self, item_id, pk):
        return self.items.get((pk, item_id))

    async def upsert(self, item, pk):
        assert item["pk"] == pk
        self.items[(pk, item["id"])] = json.loads(json.dumps(item))
        self.writes.append((pk, item["id"]))

    async def query(self, query, pk, parameters=None):
        return [item for (p, _), item in self.items.items() if p == pk]

    async def aclose(self):
        pass


class CosmosStoreTests(unittest.TestCase):
    def test_scan_round_trip_and_latest_pointer_written_last(self):
        fake = FakeCosmos()
        cosmos_store = CosmosStore(fake)
        scan = sample_scan()
        with mock.patch.object(store, "MAP_CHUNK", 2):
            run(cosmos_store.save_scan(scan))
        self.assertEqual(fake.writes[-1], ("state", "latest-scan"))
        self.assertEqual(sum(1 for pk, i in fake.writes if i.startswith("resource_tags-")), 3)
        loaded = run(cosmos_store.load_latest())
        self.assertEqual(loaded.model_dump(exclude={"findings"}), scan.model_dump(exclude={"findings"}))
        self.assertEqual([f.id for f in loaded.findings][:2], [f.id for f in sorted(scan.findings, key=lambda f: f.severity != Severity.HIGH)][:2])
        self.assertEqual(len(loaded.findings), 60)
        self.assertEqual(run(cosmos_store.list_scans())[0]["findings"], 60)
        self.assertIsNone(run(cosmos_store.load_scan("scan-missing")))

    def test_profile_seeding_and_remediation(self):
        fake = FakeCosmos()
        cosmos_store = CosmosStore(fake)
        with tempfile.TemporaryDirectory() as tmp:
            bundled = Path(tmp) / "profile.json"
            bundled.write_text(Profile(applications=[Application(name="Shop", resource_groups=["rg"])]).model_dump_json(), encoding="utf-8")
            self.assertEqual(run(cosmos_store.load_profile(bundled)).applications[0].name, "Shop")
        self.assertIn(("state", "profile"), fake.items)  # seeded so the dashboard sees the same profile
        self.assertEqual(run(cosmos_store.load_profile(Path("missing.json"))).applications[0].name, "Shop")
        run(cosmos_store.save_remediation("F-1", {"markdown": "m", "scan_id": "s"}))
        self.assertEqual(run(cosmos_store.get_remediation("F-1")), {"markdown": "m", "scan_id": "s"})


class Credential:
    def get_token(self, scope):
        self.scope = scope
        return AccessToken("tok", int(time.time()) + 3600)


class CosmosClientTests(unittest.TestCase):
    def make(self, handler):
        credential = Credential()
        client = cosmos.CosmosClient("https://acct.documents.azure.com:443/", "waf", "waf", credential,
                                     transport=httpx.MockTransport(handler))
        return client, credential

    def test_requests_are_signed_and_paged(self):
        seen = []
        pages = iter([({"Documents": [{"id": "a"}]}, {"x-ms-continuation": "c1"}), ({"Documents": [{"id": "b"}]}, {})])

        def handler(request):
            seen.append(request)
            if request.method == "GET":
                return httpx.Response(404, json={"message": "nope"})
            if request.headers.get("x-ms-documentdb-isquery"):
                body, headers = next(pages)
                return httpx.Response(200, json=body, headers=headers)
            return httpx.Response(201, json={})

        client, credential = self.make(handler)

        async def go():
            self.assertIsNone(await client.read("x", "state"))
            await client.upsert({"id": "x", "pk": "state"}, "state")
            return await client.query("SELECT * FROM c", "scan:1")

        self.assertEqual([d["id"] for d in run(go())], ["a", "b"])
        self.assertEqual(credential.scope, "https://acct.documents.azure.com/.default")
        get, upsert, query1, query2 = seen
        self.assertEqual(unquote(get.headers["authorization"]), "type=aad&ver=1.0&sig=tok")
        self.assertEqual(get.url.path, "/dbs/waf/colls/waf/docs/x")
        self.assertEqual(upsert.headers["x-ms-documentdb-partitionkey"], '["state"]')
        self.assertEqual(upsert.headers["x-ms-documentdb-is-upsert"], "True")
        self.assertEqual(query2.headers["x-ms-continuation"], "c1")
        self.assertEqual(query1.headers["content-type"], "application/query+json")

    def test_retries_throttling_and_raises_errors(self):
        responses = iter([httpx.Response(429, headers={"x-ms-retry-after-ms": "10"}), httpx.Response(200, json={"id": "x"}),
                          httpx.Response(403, json={"message": "Forbidden by RBAC"})])
        client, _ = self.make(lambda request: next(responses))
        self.assertEqual(run(client.read("x", "state")), {"id": "x"})
        with self.assertRaises(cosmos.CosmosError) as error:
            run(client.read("y", "state"))
        self.assertEqual(error.exception.status_code, 403)
        self.assertLess(cosmos.cosmos_retry_delay(httpx.Headers({"x-ms-retry-after-ms": "100"}), 0), 0.31)


class ApiStoreTests(unittest.TestCase):
    def test_calls_dashboard_api_with_token_and_retries(self):
        seen = []
        responses = iter([
            httpx.Response(503),
            httpx.Response(200, json={"scan_id": "scan-1"}),
            httpx.Response(404, json={"detail": "none"}),
            httpx.Response(201, json={"scan_id": "scan-1"}),
            httpx.Response(500, text="boom"),
        ])

        def handler(request):
            seen.append(request)
            return next(responses)

        credential = Credential()
        api = store.ApiStore("https://dash.example/", "api://client/.default", credential, transport=httpx.MockTransport(handler))
        with mock.patch("waf.store.asyncio.sleep", new=mock.AsyncMock()):
            self.assertEqual(run(api.latest_scan_id()), "scan-1")
            self.assertIsNone(run(api.get_remediation("F-1")))
            run(api.save_scan(sample_scan("scan-1", count=2)))
            with self.assertRaises(RuntimeError):
                run(api.save_profile(Profile()))
        self.assertEqual(credential.scope, "api://client/.default")
        self.assertEqual(seen[0].headers["authorization"], "Bearer tok")
        self.assertEqual(seen[0].headers["x-waf-client"], "dashboard")
        self.assertEqual(seen[3].url.path, "/api/store/scans")
        self.assertEqual(json.loads(seen[3].content)["scan_id"], "scan-1")

    def test_create_store_prefers_dashboard_api(self):
        env = {"WAF_STORE_URL": "https://dash.example", "WAF_STORE_SCOPE": "api://c/.default", "WAF_COSMOS_ENDPOINT": "https://x"}
        with mock.patch.dict(os.environ, env):
            self.assertIsInstance(store.create_store(Credential()), store.ApiStore)
        with mock.patch.dict(os.environ, {"WAF_STORE_URL": "https://dash.example"}, clear=True), self.assertRaises(ValueError):
            store.create_store(Credential())


class ToolTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {"WAF_DATA_DIR": self.tmp.name})
        self.env.start()
        self.bundled = mock.patch.object(store, "BUNDLED_PROFILE", Path(self.tmp.name) / "none.json")
        self.bundled.start()
        tools._store = FileStore(Path(self.tmp.name))
        tools._latest = None

    def tearDown(self):
        self.bundled.stop()
        self.env.stop()
        self.tmp.cleanup()
        tools._store = None
        tools._latest = None

    def call(self, fn, **kwargs):
        return json.loads(run(fn.func(**kwargs)))

    def save(self, scan):
        run(tools._store.save_scan(scan))

    def test_no_scan_yet(self):
        self.assertIn("run_environment_scan", self.call(tools.get_scan_summary)["error"])

    def test_list_findings_paging_and_grouping(self):
        self.save(sample_scan())
        page = self.call(tools.list_findings, limit=500, offset=55)
        self.assertEqual(page["total_matching"], 60)
        self.assertEqual(len(page["items"]), 5)
        self.assertEqual(len(self.call(tools.list_findings)["items"]), 20)
        self.assertEqual(self.call(tools.list_findings, grouped=True)["items"][0]["affected_resources"], 60)

    def test_finding_details_and_newer_scan_from_another_process(self):
        self.save(sample_scan())
        details = self.call(tools.get_finding_details, finding_id=" f-000000000001 ")
        self.assertEqual((details["resource_name"], details["other_resources_with_same_issue"]), ("n1", 59))
        self.assertIn("error", self.call(tools.get_finding_details, finding_id="F-missing"))
        # The dashboard or scheduled job saves a newer scan; the agent picks it up without a restart.
        self.save(sample_scan("scan-20260102-000000", count=3))
        self.assertEqual(self.call(tools.get_scan_summary)["total_findings"], 3)

    def test_scan_requires_configuration(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIn("WAF_SUBSCRIPTION_IDS", self.call(tools.run_environment_scan)["error"])

    def test_goals_are_saved_and_used(self):
        self.save(sample_scan())
        self.call(tools.set_pillar_goal, pillar="Reliability", priority="Off")
        self.assertEqual(run(tools._store.load_profile()).goals[Pillar.RELIABILITY].priority.value, "Off")
        result = self.call(tools.get_prioritized_recommendations)
        self.assertEqual(result["total_matching"], 0)
        self.assertFalse(result["profile_is_default"])
        self.assertIn("error", self.call(tools.set_cost_reduction_target, percent=150))

    def test_define_and_remove_application(self):
        self.save(sample_scan())
        self.assertIn("error", self.call(tools.define_application, name="Shop"))
        defined = self.call(tools.define_application, name="Shop", resource_groups=["rg", "rg-missing"], criticality="Mission-critical")
        self.assertIn("rg-missing", defined["warning"])
        self.assertEqual(self.call(tools.get_application_report, application="shop")["applications"][0]["findings"], 60)
        self.assertEqual(len(self.call(tools.list_findings, application="Shop", limit=50)["items"]), 50)
        self.assertIn("error", self.call(tools.get_prioritized_recommendations, application="nope"))
        self.call(tools.remove_application, name="SHOP")
        self.assertEqual(run(tools._store.load_profile()).applications, [])


if __name__ == "__main__":
    unittest.main()
