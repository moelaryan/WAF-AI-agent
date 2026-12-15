import asyncio
import json
import os
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT.parent / "well-architected-agent")]

from fastapi.testclient import TestClient  # noqa: E402

import app as dashboard  # noqa: E402
from agent_client import AgentClient, output_text  # noqa: E402
from render import split_sections, to_html  # noqa: E402
from waf.models import Finding, Pillar, ScanResult, Severity, Source  # noqa: E402
from waf.profile import Profile  # noqa: E402
from waf.store import ApiStore, FileStore  # noqa: E402

SUB = "00000000-0000-0000-0000-000000000001"
HEADERS = {"X-WAF-Client": "dashboard"}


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


if __name__ == "__main__":
    unittest.main()
