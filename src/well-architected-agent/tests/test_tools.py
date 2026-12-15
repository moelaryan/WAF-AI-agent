import asyncio
import json
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from waf import config, store, tools
from waf.models import Finding, Pillar, ScanResult, Severity, Source
from waf.profile import Profile

SUB = "00000000-0000-0000-0000-000000000001"


def sample_scan() -> ScanResult:
    now = datetime.now(timezone.utc)
    findings = [
        Finding(id=f"F-{i:012x}", pillar=Pillar.RELIABILITY, severity=Severity.HIGH, source=Source.ADVISOR,
                title="Zone redundancy", rule_id="r1", resource_id=f"/subscriptions/{SUB}/resourceGroups/rg/providers/A.B/c/n{i}",
                resource_name=f"n{i}", resource_group="rg")
        for i in range(60)
    ]
    return ScanResult(scan_id="scan-20260101-000000", started_at=now, completed_at=now, subscription_ids=[SUB], findings=findings)


class ConfigTests(unittest.TestCase):
    def test_parses_and_validates(self):
        with mock.patch.dict(os.environ, {"WAF_SUBSCRIPTION_IDS": f" {SUB} ;{SUB},"}):
            self.assertEqual(config.subscription_ids_from_env(), [SUB])
        with mock.patch.dict(os.environ, {"WAF_SUBSCRIPTION_IDS": "my-sub"}):
            with self.assertRaises(ValueError):
                config.subscription_ids_from_env()
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(config.subscription_ids_from_env(), [])


class StoreTests(unittest.TestCase):
    def test_round_trip_and_retention(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            self.assertIsNone(store.load_latest(directory))
            for minute in range(store.KEEP_SCANS + 2):
                scan = sample_scan()
                scan.scan_id = f"scan-20260101-00{minute:02d}00"
                store.save_scan(scan, directory)
            self.assertEqual(store.load_latest(directory).scan_id, scan.scan_id)
            self.assertEqual(len(list((directory / "scans").glob("scan-*.json"))), store.KEEP_SCANS)


class ToolTests(unittest.TestCase):
    def setUp(self):
        tools._latest = None

    def tearDown(self):
        tools._latest = None

    def call(self, fn, **kwargs):
        return json.loads(fn.func(**kwargs))

    def test_no_scan_yet(self):
        with mock.patch.object(tools, "load_latest", return_value=None):
            self.assertIn("run_environment_scan", self.call(tools.get_scan_summary)["error"])

    def test_list_findings_paging_and_grouping(self):
        tools._latest = sample_scan()
        page = self.call(tools.list_findings, limit=500, offset=55)
        self.assertEqual(page["total_matching"], 60)
        self.assertEqual(len(page["items"]), 5)
        self.assertEqual(len(self.call(tools.list_findings)["items"]), 20)
        grouped = self.call(tools.list_findings, grouped=True)
        self.assertEqual(grouped["items"][0]["affected_resources"], 60)

    def test_finding_details(self):
        tools._latest = sample_scan()
        details = self.call(tools.get_finding_details, finding_id=" f-000000000001 ")
        self.assertEqual(details["resource_name"], "n1")
        self.assertEqual(details["other_resources_with_same_issue"], 59)
        self.assertIn("error", self.call(tools.get_finding_details, finding_id="F-missing"))

    def test_scan_requires_configuration(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            result = json.loads(asyncio.run(tools.run_environment_scan.func()))
        self.assertIn("WAF_SUBSCRIPTION_IDS", result["error"])


class ProfileToolTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {"WAF_DATA_DIR": self.tmp.name})
        self.env.start()
        tools._profile = Profile()
        scan = sample_scan()
        scan.resource_groups = {"rg": 60}
        tools._latest = scan

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()
        tools._profile = None
        tools._latest = None

    def call(self, fn, **kwargs):
        return json.loads(fn.func(**kwargs))

    def test_goals_are_saved_and_used(self):
        self.call(tools.set_pillar_goal, pillar="Reliability", priority="Off")
        self.assertEqual(store.load_profile().goals[Pillar.RELIABILITY].priority.value, "Off")
        result = self.call(tools.get_prioritized_recommendations)
        self.assertEqual(result["total_matching"], 0)
        self.assertFalse(result["profile_is_default"])
        self.assertIn("error", self.call(tools.set_cost_reduction_target, percent=150))

    def test_define_and_remove_application(self):
        self.assertIn("error", self.call(tools.define_application, name="Shop"))
        defined = self.call(tools.define_application, name="Shop", resource_groups=["rg", "rg-missing"], criticality="Mission-critical")
        self.assertIn("rg-missing", defined["warning"])
        report = self.call(tools.get_application_report, application="shop")
        self.assertEqual(report["applications"][0]["findings"], 60)
        self.assertEqual(len(self.call(tools.list_findings, application="Shop", limit=50)["items"]), 50)
        self.assertIn("error", self.call(tools.get_prioritized_recommendations, application="nope"))
        self.call(tools.remove_application, name="SHOP")
        self.assertEqual(store.load_profile().applications, [])


if __name__ == "__main__":
    unittest.main()
