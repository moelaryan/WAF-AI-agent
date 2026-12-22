import asyncio
import io
import json
import os
import sys
import tempfile
import time
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT.parent / "well-architected-agent"), str(Path(__file__).resolve().parent)]

from fastapi.testclient import TestClient  # noqa: E402

import app as dashboard  # noqa: E402
from agent_client import AgentClient, AgentError, output_text  # noqa: E402
from render import split_sections, to_html  # noqa: E402
from waf.models import Finding, Pillar, ScanResult, Severity, Source  # noqa: E402
from waf.profile import Profile  # noqa: E402
from waf.store import ApiStore, FileStore  # noqa: E402

SUB = "00000000-0000-0000-0000-000000000001"
HEADERS = {"X-WAF-Client": "dashboard"}


def make_zip(entries: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, text in entries.items():
            archive.writestr(name, text)
    return buffer.getvalue()


def sample_scan() -> ScanResult:
    now = datetime.now(timezone.utc)
    findings = [
        Finding(id=f"F-{i:012x}", pillar=Pillar.RELIABILITY, severity=Severity.HIGH, source=Source.ADVISOR,
                title="Enable zone redundancy for storage accounts", rule_id="zr", recommendation="Use ZRS.",
                resource_id=f"/subscriptions/{SUB}/resourceGroups/rg-shop/providers/Microsoft.Storage/storageAccounts/st{i}",
                resource_name=f"st{i}", resource_group="rg-shop", resource_type="Microsoft.Storage/storageAccounts")
        for i in range(3)
    ]
    return ScanResult(scan_id="scan-20260101-000000", started_at=now, completed_at=now, subscription_ids=[SUB],
                      findings=findings, resource_groups={"rg-shop": 3})


class FakeAgent:
    def __init__(self, text="## Azure portal\n1. Open it\n## Azure CLI\n```bash\naz storage account update\n```\n## Bicep\n```bicep\nresource x\n```\n## Notes\nCosts more."):
        self.text = text
        self.calls: list[tuple[str, str | None]] = []

    async def create_conversation(self):
        return "conv_1"

    async def respond(self, message, conversation_id=None):
        self.calls.append((message, conversation_id))
        return self.text, conversation_id

    async def aclose(self):
        pass


class DashboardCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        env = {"WAF_DATA_DIR": self.tmp.name, "WAF_SUBSCRIPTION_IDS": SUB}
        self.env = mock.patch.dict(os.environ, env)
        self.env.start()
        os.environ.pop("WAF_COSMOS_ENDPOINT", None)
        os.environ.pop("WAF_AGENT_ENDPOINT", None)
        os.environ.pop("WAF_REQUIRE_AUTH", None)
        self.bundled = mock.patch("waf.store.BUNDLED_PROFILE", Path(self.tmp.name) / "none.json")
        self.bundled.start()
        asyncio.run(FileStore(Path(self.tmp.name)).save_scan(sample_scan()))
        self.client = TestClient(dashboard.app)
        self.client.__enter__()
        dashboard.state.latest = None
        dashboard.state.agent = FakeAgent()

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.bundled.stop()
        self.env.stop()
        self.tmp.cleanup()


class DashboardTests(DashboardCase):
    def test_security(self):
        self.assertEqual(self.client.get("/healthz").status_code, 200)
        self.assertEqual(self.client.put("/api/profile", json={}).status_code, 403)
        with mock.patch.dict(os.environ, {"WAF_REQUIRE_AUTH": "true"}):
            self.assertEqual(self.client.get("/api/summary").status_code, 401)
            self.assertEqual(self.client.get("/api/me", headers={"X-MS-CLIENT-PRINCIPAL-ID": "u", "X-MS-CLIENT-PRINCIPAL-NAME": "me@x"}).json()["name"], "me@x")
        response = self.client.get("/")
        self.assertIn("script-src 'self'", response.headers["content-security-policy"])

    def test_summary_recommendations_and_detail(self):
        summary = self.client.get("/api/summary").json()
        self.assertEqual(summary["summary"]["total_findings"], 3)
        self.assertEqual(summary["history"][0]["findings"], 3)
        items = self.client.get("/api/recommendations").json()["items"]
        self.assertEqual(items[0]["affected_resources"], 3)
        detail = self.client.get("/api/recommendations/detail", params={"source": items[0]["source"], "rule_id": items[0]["rule_id"]}).json()
        self.assertEqual(len(detail["findings"]), 3)
        self.assertEqual(detail["guidance"], "Use ZRS.")
        self.assertEqual(self.client.get("/api/recommendations/detail", params={"source": "x", "rule_id": "y"}).status_code, 404)
        self.assertEqual(self.client.get("/api/findings/F-000000000001").json()["resource_name"], "st1")

    def test_recommendations_lens_filter(self):
        data = self.client.get("/api/recommendations", params={"lens": "mission_critical"}).json()
        self.assertEqual(data["lens"]["name"], "Mission-critical")
        self.assertIn("Mission-critical lens: Reliability weighted x1.5", data["items"][0]["why"])
        self.assertEqual(self.client.get("/api/recommendations", params={"lens": "app_platform"}).json()["items"], [])
        self.assertEqual(self.client.get("/api/recommendations", params={"lens": "nope"}).status_code, 422)
        self.assertIn("Lens.ai", {lens["baseline"] for lens in self.client.get("/api/lenses").json()})

    def test_profile_round_trip_reranks(self):
        profile = self.client.get("/api/profile").json()
        self.assertEqual(profile["resource_groups"], ["rg-shop"])
        payload = profile["profile"]
        payload["goals"]["Reliability"]["priority"] = "Off"
        payload["applications"] = [{"name": "Shop", "resource_groups": ["rg-shop"], "criticality": "Mission-critical"}]
        self.assertEqual(self.client.put("/api/profile", json=payload, headers=HEADERS).status_code, 200)
        self.assertEqual(self.client.get("/api/recommendations").json()["items"], [])
        self.assertEqual(self.client.get("/api/applications").json()["applications"][0]["findings"], 3)
        payload["applications"].append({"name": "shop", "resource_groups": ["rg-shop"]})
        self.assertEqual(self.client.put("/api/profile", json=payload, headers=HEADERS).status_code, 422)
        payload["cost_reduction_target_percent"] = 500
        self.assertEqual(self.client.put("/api/profile", json=payload, headers=HEADERS).status_code, 422)

    def test_remediation_is_generated_once_and_cached(self):
        start = self.client.post("/api/remediation/F-000000000000", json={}, headers=HEADERS).json()
        self.assertEqual(start["status"], "generating")
        for _ in range(50):
            state = self.client.get("/api/remediation/F-000000000000").json()
            if state["status"] != "generating":
                break
            time.sleep(0.05)
        self.assertEqual(state["status"], "ready")
        self.assertEqual(set(state["tabs"]), {"portal", "cli", "bicep", "notes"})
        self.assertIn("3 affected resources", dashboard.state.agent.calls[0][0])
        cached = self.client.post("/api/remediation/F-000000000000", json={}, headers=HEADERS).json()
        self.assertEqual(cached["status"], "ready")
        self.assertEqual(len(dashboard.state.agent.calls), 1)
        self.assertEqual(self.client.post("/api/remediation/F-missing", json={}, headers=HEADERS).status_code, 404)

    def test_chat_keeps_conversation(self):
        reply = self.client.post("/api/chat", json={"message": "hi"}, headers=HEADERS).json()
        self.assertEqual(reply["conversation_id"], "conv_1")
        self.client.post("/api/chat", json={"message": "again", "conversation_id": "conv_1"}, headers=HEADERS)
        self.assertEqual(dashboard.state.agent.calls[-1], ("again", "conv_1"))
        self.assertEqual(self.client.post("/api/chat", json={"message": ""}, headers=HEADERS).status_code, 422)

    def test_scan_runs_in_background(self):
        async def fake_scan(subscriptions, **_):
            scan = sample_scan()
            scan.scan_id = "scan-20260102-000000"
            return scan

        with mock.patch.object(dashboard, "run_scan", fake_scan):
            self.assertTrue(self.client.post("/api/scan", json={}, headers=HEADERS).json()["running"])
            for _ in range(50):
                status = self.client.get("/api/scan/status").json()
                if not status["running"]:
                    break
                time.sleep(0.05)
        self.assertEqual(status["scan_id"], "scan-20260102-000000")
        self.assertEqual(len(self.client.get("/api/summary").json()["history"]), 2)


class StoreApiTests(DashboardCase):
    """The hosted agent's ApiStore against the real dashboard app, in memory."""

    def api_store(self):
        class Cred:
            def get_token(self, scope):
                from azure.core.credentials import AccessToken
                return AccessToken("tok", int(time.time()) + 3600)

        return ApiStore("http://dashboard", "api://c/.default", Cred(), transport=httpx.ASGITransport(app=dashboard.app))

    def test_round_trip_through_dashboard(self):
        api = self.api_store()

        async def run():
            self.assertEqual(await api.latest_scan_id(), "scan-20260101-000000")
            scan = await api.load_latest()
            scan.scan_id = "scan-20260103-000000"
            await api.save_scan(scan)
            self.assertIsNone(await api.read_profile())
            await api.save_profile(Profile(cost_reduction_target_percent=25))
            await api.save_remediation("F-1", {"markdown": "fix", "scan_id": scan.scan_id})
            return (await api.latest_scan_id(), await api.load_profile(), await api.get_remediation("F-1"), await api.list_scans())

        latest, profile, remediation, scans = asyncio.run(run())
        self.assertEqual(latest, "scan-20260103-000000")
        self.assertEqual(profile.cost_reduction_target_percent, 25)
        self.assertEqual(remediation["markdown"], "fix")
        self.assertEqual(len(scans), 2)
        # The dashboard sees what the agent saved.
        self.assertEqual(self.client.get("/api/summary").json()["summary"]["profile"]["is_default"], False)

    def test_store_api_restricted_to_configured_principals(self):
        env = {"WAF_REQUIRE_AUTH": "true", "WAF_STORE_PRINCIPALS": "AGENT-ID, owner-id"}
        with mock.patch.dict(os.environ, env):
            self.assertEqual(self.client.get("/api/store/latest", headers={"X-MS-CLIENT-PRINCIPAL-ID": "someone"}).status_code, 403)
            self.assertEqual(self.client.get("/api/store/latest", headers={"X-MS-CLIENT-PRINCIPAL-ID": "agent-id"}).status_code, 200)
        self.assertEqual(self.client.post("/api/store/scans", content="{}", headers=HEADERS).status_code, 422)

    def test_tracking_round_trip_through_dashboard(self):
        from waf.tracking import Status, set_status

        api = self.api_store()
        scan = sample_scan()

        async def run():
            records = await api.load_tracking()
            await api.save_tracking_records(set_status(records, scan.findings[:1], Status.DISMISSED, "Test account", "agent"))
            return await api.load_tracking()

        loaded = asyncio.run(run())
        self.assertEqual(loaded[scan.findings[0].id].note, "Test account")
        self.assertEqual(self.client.put("/api/store/tracking", content="[{\"bad\": 1}]", headers=HEADERS).status_code, 422)


class ScopeAndTrackingRouteTests(DashboardCase):
    def test_status_changes_hide_and_show_findings(self):
        items = self.client.get("/api/recommendations").json()["items"]
        self.assertEqual(items[0]["status"], "Open")
        body = {"status": "Accepted risk", "finding_ids": ["F-000000000000"], "review_by": "2999-01-01"}
        self.assertEqual(self.client.put("/api/tracking", json=body, headers=HEADERS).status_code, 422)  # needs a reason
        body["note"] = "Zone outage tolerated for dev"
        self.assertEqual(self.client.put("/api/tracking", json=body, headers=HEADERS).json()["updated"], 1)
        data = self.client.get("/api/recommendations").json()
        self.assertEqual((data["items"][0]["affected_resources"], data["hidden_findings"]), (2, 1))
        shown = self.client.get("/api/recommendations", params={"include_suppressed": "true"}).json()["items"][0]
        self.assertEqual(shown["status_counts"], {"Accepted risk": 1, "Open": 2})
        whole = {"status": "In progress", "source": items[0]["source"], "rule_id": items[0]["rule_id"]}
        self.assertEqual(self.client.put("/api/tracking", json=whole, headers=HEADERS).json()["updated"], 3)
        tracking = self.client.get("/api/tracking").json()
        self.assertEqual(tracking["by_status"], {"In progress": 3})
        self.assertEqual(self.client.get("/api/summary").json()["tracking"]["by_status"], {"In progress": 3})

    def test_scope_saved_separately_from_goals(self):
        self.assertEqual(self.client.put("/api/scope", json={"subscription_ids": ["nope"]}, headers=HEADERS).status_code, 422)
        scope = {"subscription_ids": [SUB], "management_group_ids": [], "regions": ["eastus2"]}
        self.assertEqual(self.client.put("/api/scope", json=scope, headers=HEADERS).json()["scope"], scope)
        payload = self.client.get("/api/profile").json()["profile"]
        payload.pop("scope")
        payload["cost_reduction_target_percent"] = 10
        self.assertEqual(self.client.put("/api/profile", json=payload, headers=HEADERS).json()["profile"]["scope"], scope)

    def test_scan_uses_saved_scope(self):
        scope = {"subscription_ids": ["00000000-0000-0000-0000-000000000002"], "regions": ["westus"]}
        self.client.put("/api/scope", json=scope, headers=HEADERS)
        started = asyncio.Event()

        async def fake_scan(subscriptions, regions, management_groups=None):
            self.seen = (subscriptions, regions, management_groups)
            dashboard.state.scan_status = {"running": False}
            started.set()

        with mock.patch.object(dashboard, "_scan", fake_scan):
            status = self.client.post("/api/scan", headers=HEADERS).json()
        self.assertEqual((status["subscriptions"], status["regions"]), (1, ["westus"]))
        self.assertEqual(self.seen, (scope["subscription_ids"], ["westus"], []))

        # Only a management group: the deployment default isn't added, and the group is resolved at scan time.
        self.client.put("/api/scope", json={"management_group_ids": ["contoso"]}, headers=HEADERS)
        with mock.patch.object(dashboard, "_scan", fake_scan), mock.patch.dict(os.environ, {"WAF_SUBSCRIPTION_IDS": SUB}):
            status = self.client.post("/api/scan", headers=HEADERS).json()
        self.assertEqual(status["management_groups"], ["contoso"])
        self.assertEqual(self.seen, ([], [], ["contoso"]))


class IacRouteTests(DashboardCase):
    def fake_analyze(self, files, name, baseline, review_id):
        from tests_support import sample_iac_review

        review = sample_iac_review(review_id)
        review.name, review.baseline, review.sources = name, baseline, files
        review.files = sorted(files)
        return review

    def wait(self, url):
        for _ in range(100):
            state = self.client.get(url).json()
            if state["status"] not in ("running", "generating"):
                return state
            time.sleep(0.05)
        self.fail(f"{url} didn't finish")

    def test_upload_review_and_agent_review(self):
        upload = make_zip({"proj/main.bicep": "param a string", "proj/modules/sql.bicep": "param b string"})
        with mock.patch.object(dashboard, "analyzer_available", return_value=(True, "")), \
                mock.patch.object(dashboard, "analyze", self.fake_analyze):
            started = self.client.post("/api/iac/reviews", params={"name": "proj.zip", "baseline": "Azure.Pillar.Security"},
                                       content=upload, headers={**HEADERS, "Content-Type": "application/octet-stream"}).json()
            review_id = started["review_id"]
            self.assertEqual(self.wait(f"/api/iac/reviews/{review_id}/status")["status"], "completed")
        listing = self.client.get("/api/iac/reviews").json()
        self.assertEqual(listing["reviews"][0]["review_id"], review_id)
        detail = self.client.get(f"/api/iac/reviews/{review_id}").json()
        self.assertEqual(detail["file_list"], ["main.bicep", "modules/sql.bicep"])
        self.assertEqual(detail["baseline"], "Azure.Pillar.Security")
        self.assertEqual(self.client.get(f"/api/iac/reviews/{review_id}/source", params={"path": "main.bicep"}).json()["text"], "param a string")
        self.assertEqual(self.client.get(f"/api/iac/reviews/{review_id}/source", params={"path": "../x"}).status_code, 404)

        dashboard.state.agent.text = "## Summary\nA web app.\n## Top risks\n1. TLS\n## Recommended changes\n```bicep\nx\n```\n## Trade-offs and gaps\nCost."
        self.assertEqual(self.client.post(f"/api/iac/reviews/{review_id}/agent-review", json={}, headers=HEADERS).json()["status"], "generating")
        ready = self.wait(f"/api/iac/reviews/{review_id}/agent-review")
        self.assertEqual(set(ready["tabs"]), {"summary", "risks", "changes", "tradeoffs"})
        self.assertIn(review_id, dashboard.state.agent.calls[-1][0])

    def test_inline_and_sample_reviews(self):
        with mock.patch.object(dashboard, "analyzer_available", return_value=(True, "")), \
                mock.patch.object(dashboard, "analyze", self.fake_analyze):
            inline = self.client.post("/api/iac/reviews/inline", json={"files": {"main.bicep": "param a string"}, "name": "chat"}, headers=HEADERS)
            self.assertEqual(inline.status_code, 202)
            sample = self.client.post("/api/iac/reviews/sample", json={}, headers=HEADERS).json()
            self.wait(f"/api/iac/reviews/{sample['review_id']}/status")
        sample_files = self.client.get(f"/api/iac/reviews/{sample['review_id']}").json()["file_list"]
        self.assertEqual(sample_files, ["main.bicep", "modules/keyvault.bicep", "modules/sql.bicep"])

    def test_rejections(self):
        with mock.patch.object(dashboard, "analyzer_available", return_value=(False, "IaC review needs pwsh")):
            self.assertEqual(self.client.post("/api/iac/reviews/inline", json={"files": {"main.bicep": "x"}}, headers=HEADERS).status_code, 503)
        with mock.patch.object(dashboard, "analyzer_available", return_value=(True, "")):
            bad_ref = {"files": {"main.bicep": "var x = loadTextContent('../../etc/passwd')"}}
            self.assertEqual(self.client.post("/api/iac/reviews/inline", json=bad_ref, headers=HEADERS).status_code, 422)
            self.assertEqual(self.client.post("/api/iac/reviews/inline", json={"files": {"main.bicep": "x"}, "baseline": "Nope"},
                                              headers=HEADERS).status_code, 422)
            self.assertEqual(self.client.post("/api/iac/reviews", params={"name": "a.zip"}, content=b"PK\x03\x04junk",
                                              headers=HEADERS).status_code, 422)
            self.assertEqual(self.client.post("/api/iac/reviews", params={"name": "a.bicep"}, content=b"x").status_code, 403)
        self.assertEqual(self.client.get("/api/iac/reviews/iac-missing").status_code, 404)
        self.assertEqual(self.client.get("/api/iac/reviews/..%2Fprofile").status_code, 404)

    def test_terraform_reviews(self):
        upload = make_zip({"proj/main.tf": 'module "net" {\n  source = "./modules/net"\n}\n', "proj/modules/net/main.tf": "",
                           "proj/package.json": "{}"})
        with mock.patch.object(dashboard, "analyzer_available", return_value=(True, "")) as available, \
                mock.patch.object(dashboard, "analyze", self.fake_analyze):
            started = self.client.post("/api/iac/reviews", params={"name": "proj.zip"}, content=upload,
                                       headers={**HEADERS, "Content-Type": "application/octet-stream"})
            self.assertEqual(started.status_code, 202)
            self.wait(f"/api/iac/reviews/{started.json()['review_id']}/status")
            available.assert_called_with("terraform")
            sample = self.client.post("/api/iac/reviews/sample", params={"language": "terraform"}, json={}, headers=HEADERS).json()
            self.wait(f"/api/iac/reviews/{sample['review_id']}/status")
            for body in ({"files": {"main.tf": ""}, "baseline": "Azure.MCSB.v1"}, {"files": {"main.tf": "", "main.bicep": ""}},
                         {"files": {"main.tf": 'module "a" {\n  source = "git::https://example.com/m.git"\n}'}}):
                with self.subTest(body=body):
                    self.assertEqual(self.client.post("/api/iac/reviews/inline", json=body, headers=HEADERS).status_code, 422)
        self.assertEqual(self.client.get(f"/api/iac/reviews/{started.json()['review_id']}").json()["file_list"],
                         ["main.tf", "modules/net/main.tf"])
        self.assertEqual(self.client.get(f"/api/iac/reviews/{sample['review_id']}").json()["file_list"],
                         ["main.tf", "modules/network/main.tf"])
        listing = self.client.get("/api/iac/reviews").json()
        self.assertNotIn("Azure.MCSB.v1", listing["terraform_baselines"])
        self.assertEqual(set(listing["languages"]), {"bicep", "terraform"})

    def test_store_routes_for_the_agent(self):
        from tests_support import sample_iac_review

        review = sample_iac_review("iac-20260101-000000-beef")
        self.assertEqual(self.client.post("/api/store/iac", content=review.model_dump_json(), headers=HEADERS).status_code, 201)
        self.assertEqual(self.client.get("/api/store/iac").json()[0]["review_id"], review.review_id)
        self.assertEqual(self.client.get(f"/api/store/iac/{review.review_id}").json()["sources"], review.sources)


class McpTests(DashboardCase):
    TENANT, CLIENT, USER = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222", "33333333-3333-3333-3333-333333333333"
    VSCODE = "aebc6443-996d-45c2-90f0-388ff96faa56"
    MCP_HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}

    def rpc(self, method, params=None, headers=None):
        body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
        return self.client.post("/mcp", json=body, headers={**self.MCP_HEADERS, **(headers or {})})

    def call_tool(self, name, arguments=None, headers=None):
        response = self.rpc("tools/call", {"name": name, "arguments": arguments or {}}, headers)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["result"]

    def test_tools_read_the_dashboard_data(self):
        names = {t["name"] for t in self.rpc("tools/list").json()["result"]["tools"]}
        self.assertTrue({"get_scan_summary", "get_prioritized_recommendations", "review_iac", "set_finding_status"} <= names)
        result = self.call_tool("get_prioritized_recommendations", {"limit": 5})
        self.assertEqual(result["structuredContent"]["items"][0]["affected_resources"], 3)
        updated = self.call_tool("set_finding_status", {"status": "In progress", "finding_ids": ["F-000000000001"]})
        self.assertEqual(updated["structuredContent"]["updated"], 1)
        self.assertEqual(self.client.get("/api/tracking").json()["by_status"], {"In progress": 1})
        missing = self.call_tool("get_finding_details", {"finding_id": "F-nope"})
        self.assertTrue(missing["isError"])
        lensed = self.call_tool("get_prioritized_recommendations", {"lens": "data"})["structuredContent"]
        self.assertEqual((lensed["lens"]["id"], lensed["total"]), ("data", 1))
        self.assertEqual(len(self.call_tool("list_lenses")["structuredContent"]["result"]), 5)

    def token(self, key, **overrides):
        import jwt

        now = int(time.time())
        claims = {"iss": f"https://login.microsoftonline.com/{self.TENANT}/v2.0", "aud": self.CLIENT, "iat": now, "exp": now + 600,
                  "scp": "user_impersonation", "azp": self.VSCODE, "oid": self.USER, "preferred_username": "me@contoso.com", **overrides}
        return jwt.encode(claims, key, algorithm="RS256")

    def test_authentication(self):
        from cryptography.hazmat.primitives.asymmetric import rsa

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        env = {"WAF_REQUIRE_AUTH": "true", "WAF_TENANT_ID": self.TENANT, "WAF_AUTH_CLIENT_ID": self.CLIENT, "WAF_MCP_PRINCIPALS": self.USER}
        with mock.patch.dict(os.environ, env), mock.patch("mcp_server.EntraTokenValidator._signing_key", lambda self, token: key.public_key()):
            metadata = self.client.get("/.well-known/oauth-protected-resource/mcp").json()
            self.assertEqual(metadata["resource"], "http://testserver/mcp")
            self.assertEqual(metadata["authorization_servers"], [f"https://login.microsoftonline.com/{self.TENANT}/v2.0"])
            # The scope sits under the resource URL so Entra accepts the resource parameter MCP clients send.
            self.assertEqual(metadata["scopes_supported"], ["http://testserver/mcp/user_impersonation"])

            anonymous = self.rpc("tools/list")
            self.assertEqual(anonymous.status_code, 401)
            self.assertIn('resource_metadata="http://testserver/.well-known/oauth-protected-resource/mcp"', anonymous.headers["www-authenticate"])
            self.assertIn('scope="http://testserver/mcp/user_impersonation"', anonymous.headers["www-authenticate"])
            # Container Apps sign-in headers don't count on /mcp; only a bearer token does.
            self.assertEqual(self.rpc("tools/list", headers={"X-MS-CLIENT-PRINCIPAL-ID": self.USER}).status_code, 401)

            bearer = lambda token: {"Authorization": f"Bearer {token}"}
            self.assertEqual(self.rpc("tools/list", headers=bearer(self.token(key))).status_code, 200)
            self.assertEqual(self.rpc("tools/list", headers=bearer(self.token(key, aud=f"api://{self.CLIENT}"))).status_code, 200)
            self.assertEqual(self.rpc("tools/list", headers=bearer(self.token(other))).status_code, 401)  # bad signature
            self.assertEqual(self.rpc("tools/list", headers=bearer(self.token(key, aud="api://someone-else"))).status_code, 401)
            self.assertEqual(self.rpc("tools/list", headers=bearer(self.token(key, iss="https://login.microsoftonline.com/x/v2.0"))).status_code, 401)
            self.assertEqual(self.rpc("tools/list", headers=bearer(self.token(key, exp=int(time.time()) - 3600))).status_code, 401)
            self.assertEqual(self.rpc("tools/list", headers=bearer(self.token(key, scp="other"))).status_code, 403)
            self.assertEqual(self.rpc("tools/list", headers=bearer(self.token(key, azp="44444444-4444-4444-4444-444444444444"))).status_code, 403)
            self.assertEqual(self.rpc("tools/list", headers=bearer(self.token(key, oid="55555555-5555-5555-5555-555555555555"))).status_code, 403)
            # Members of an allowed group get in; others, and tokens too large to list groups, don't.
            teammate = "55555555-5555-5555-5555-555555555555"
            with mock.patch.dict(os.environ, {"WAF_MCP_GROUPS": "66666666-6666-6666-6666-666666666666"}):
                self.assertEqual(self.rpc("tools/list", headers=bearer(self.token(key, oid=teammate, groups=["66666666-6666-6666-6666-666666666666"]))).status_code, 200)
                self.assertEqual(self.rpc("tools/list", headers=bearer(self.token(key, oid=teammate, groups=["77777777-7777-7777-7777-777777777777"]))).status_code, 403)
                overage = self.rpc("tools/list", headers=bearer(self.token(key, oid=teammate, _claim_names={"groups": "src1"})))
                self.assertEqual(overage.status_code, 403)
                self.assertIn("too many groups", overage.json()["detail"])
                self.assertEqual(self.rpc("tools/list", headers=bearer(self.token(key))).status_code, 200)

            result = self.call_tool("set_finding_status", {"status": "Dismissed", "finding_ids": ["F-000000000002"], "reason": "Test data"},
                                    headers=bearer(self.token(key)))
            self.assertEqual(result["structuredContent"]["updated"], 1)
        record = asyncio.run(dashboard.state.store.load_tracking())["F-000000000002"]
        self.assertEqual(record.updated_by, "me@contoso.com (MCP)")


class TopologyTests(DashboardCase):
    MCP_HEADERS, rpc, call_tool = McpTests.MCP_HEADERS, McpTests.rpc, McpTests.call_tool

    def save_topology_scan(self):
        from waf.profile import Application
        from waf.topology import Graph, analyze, to_stored

        rid = lambda group, kind, name: f"/subscriptions/{SUB}/resourcegroups/{group}/providers/{kind}/{name}"  # noqa: E731
        plan = rid("rg-shop", "microsoft.web/serverfarms", "plan")
        graph = Graph()
        for name in ("web", "api"):
            graph.add_edge(rid("rg-shop", "microsoft.web/sites", name), plan, "hosted-on")
        graph.add_edge(rid("rg-shop", "microsoft.web/sites", "api"), rid("rg-data", "microsoft.sql/servers", "sql"), "observed-call",
                       {"calls": 400, "failures": 100, "failure_rate": 0.25, "p95_ms": 30})
        graph.nodes[plan].props = {"skuTier": "PremiumV3", "capacity": 1}
        scan = sample_scan()
        scan.findings += analyze(graph)
        scan.topology = to_stored(graph)
        asyncio.run(dashboard.state.store.save_scan(scan))
        asyncio.run(dashboard.state.store.save_profile(Profile(applications=[Application(name="Shop", resource_groups=["rg-shop"])])))
        dashboard.state.latest = None

    def test_route_and_mcp_tool(self):
        self.assertFalse(self.client.get("/api/topology").json()["available"])  # scans from before topology
        self.save_topology_scan()
        data = self.client.get("/api/topology", params={"application": "shop"}).json()
        self.assertEqual((data["application"], data["counts"]["nodes"], data["counts"]["edges"]), ("Shop", 4, 3))
        self.assertEqual(len(data["issues"]["single_points_of_failure"]), 1)
        self.assertEqual(len(data["issues"]["failing_calls"]), 1)
        self.assertTrue(next(e for e in data["edges"] if e["kind"] == "observed-call")["failing"])
        self.assertEqual(self.client.get("/api/topology", params={"application": "nope"}).status_code, 404)
        names = {t["name"] for t in self.rpc("tools/list").json()["result"]["tools"]}
        self.assertIn("get_topology", names)
        result = self.call_tool("get_topology", {"application": "Shop"})["structuredContent"]
        self.assertIn("web → plan (hosted-on)", result["edges"])
        self.assertNotIn("nodes", result)  # compact summary for models
        self.assertTrue(self.call_tool("get_topology", {"application": "nope"})["isError"])


class RenderTests(unittest.TestCase):
    def test_markdown_is_sanitized(self):
        html = to_html("<script>alert(1)</script>\n\n[x](javascript:alert(1)) [ok](https://learn.microsoft.com)")
        self.assertNotIn("<script>", html)
        self.assertNotIn('href="javascript', html)
        self.assertIn('target="_blank" rel="noopener noreferrer" href="https://learn.microsoft.com"', html)

    def test_split_sections(self):
        sections = split_sections("Intro\n## Azure portal steps\nA\n## Azure CLI\nB\n## Bicep (IaC)\nC\n## Trade-offs\nD")
        self.assertEqual((sections["portal"], sections["cli"], sections["bicep"]), ("A", "B", "C"))
        self.assertIn("Intro", sections["notes"])
        self.assertIn("### Trade-offs", sections["notes"])


class AgentClientTests(unittest.TestCase):
    def test_respond_and_conversation(self):
        seen = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append((request.url.path, request.url.params.get("api-version"), request.headers["authorization"], request.content))
            if request.url.path.endswith("/conversations"):
                return httpx.Response(200, json={"id": "conv_9"})
            return httpx.Response(200, json={"status": "completed", "conversation": {"id": "conv_9"},
                                              "output": [{"type": "function_call"}, {"type": "message", "content": [{"type": "output_text", "text": "Hi"}]}]})

        class Cred:
            def get_token(self, scope):
                from azure.core.credentials import AccessToken
                return AccessToken("tok", int(time.time()) + 3600)

        endpoint = "https://x.services.ai.azure.com/api/projects/p/agents/a/endpoint/protocols/openai/responses?api-version=v1"
        client = AgentClient(endpoint, Cred(), transport=httpx.MockTransport(handler))

        async def run():
            conversation = await client.create_conversation()
            return await client.respond("hello", conversation)

        self.assertEqual(asyncio.run(run()), ("Hi", "conv_9"))
        self.assertTrue(seen[1][0].endswith("/protocols/openai/responses"))
        self.assertEqual((seen[1][1], seen[1][2]), ("v1", "Bearer tok"))
        self.assertEqual(json.loads(seen[1][3]), {"input": "hello", "conversation": "conv_9"})
        with self.assertRaises(ValueError):
            AgentClient("https://x/other", Cred())

    def test_output_text_ignores_tool_calls(self):
        self.assertEqual(output_text({"output": [{"type": "mcp_call"}, {"type": "message", "content": [{"type": "output_text", "text": "A"}]}]}), "A")

    def test_retries_rate_limited_one_shot_requests(self):
        responses = iter([
            {"status": "failed", "error": {"message": "Model deployment rate limit exceeded."}},
            {"status": "completed", "output": [{"type": "message", "content": [{"type": "output_text", "text": "ok"}]}]},
            {"status": "failed", "error": {"message": "Model deployment rate limit exceeded."}},
        ])

        class Cred:
            def get_token(self, scope):
                from azure.core.credentials import AccessToken
                return AccessToken("tok", int(time.time()) + 3600)

        endpoint = "https://x.services.ai.azure.com/api/projects/p/agents/a/endpoint/protocols/openai/responses?api-version=v1"
        client = AgentClient(endpoint, Cred(), transport=httpx.MockTransport(lambda request: httpx.Response(200, json=next(responses))))
        with mock.patch("agent_client.asyncio.sleep", new=mock.AsyncMock()):
            self.assertEqual(asyncio.run(client.respond("fix it"))[0], "ok")
            with self.assertRaises(AgentError):
                asyncio.run(client.respond("chat turn", "conv_1"))


if __name__ == "__main__":
    unittest.main()
