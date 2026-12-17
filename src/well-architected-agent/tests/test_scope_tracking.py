import asyncio
import tempfile
import unittest
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from tests.test_prioritize import SUB, finding, rid, scan_with
from waf import access, store
from waf.applications import AppIndex, application_footprint
from waf.arm import ArmError
from waf.collectors import ScanContext, metrics
from waf.collectors.inventory import Inventory
from waf.models import Pillar, Severity, Source
from waf.profile import Application, Profile, ScanScope
from waf.scanner import merge_findings
from waf.collectors import CollectorOutput
from waf.tracking import Status, set_status, reconcile, visible_findings

VM = f"/subscriptions/{SUB}/resourceGroups/rg-app/providers/Microsoft.Compute/virtualMachines/vm1"


def points(average, maximum, days=14):
    return {"value": [{"timeseries": [{"data": [{"average": average, "maximum": maximum} for _ in range(days)]}]}]}


class FakeMetricsArm:
    def __init__(self, response=None, error=None):
        self.response, self.error, self.urls = response, error, []

    async def resource_graph(self, query, subscription_ids, **_):
        return [{"id": VM, "name": "vm1", "size": "Standard_D4s_v5"}] if "virtualmachines" in query else []

    async def get(self, url, api_version=None):
        self.urls.append(url)
        if self.error:
            raise self.error
        return self.response


class UtilizationTests(unittest.TestCase):
    def collect(self, response=None, error=None):
        arm = FakeMetricsArm(response, error)
        ctx = ScanContext(subscription_ids=[SUB], resource_types={"microsoft.compute/virtualmachines": 1})
        return asyncio.run(metrics.collect(arm, ctx)), arm

    def test_thresholds_and_history(self):
        self.assertEqual(metrics.classify({"average": 3, "peak": 15}), ("low", Severity.MEDIUM))
        self.assertIsNone(metrics.classify({"average": 3, "peak": 40}))  # spiky, not idle
        self.assertEqual(metrics.classify({"average": 95, "peak": 100})[1], Severity.HIGH)
        self.assertIsNone(metrics.summarize(points(1, 2, days=metrics.MIN_DAYS - 1)))

    def test_underutilized_vm_becomes_cost_finding(self):
        output, arm = self.collect(points(2.0, 9.0))
        self.assertIn("metricnames=Percentage%20CPU", arm.urls[0])
        [found] = output.findings
        self.assertEqual((found.pillar, found.source), (Pillar.COST, Source.METRICS))
        self.assertEqual(found.evidence["utilization"]["average"], 2.0)
        self.assertIn("underutilized", found.title)

    def test_saturated_vm_becomes_performance_finding(self):
        [found] = self.collect(points(85.0, 99.0))[0].findings
        self.assertEqual((found.pillar, found.severity), (Pillar.PERFORMANCE, Severity.MEDIUM))

    def test_all_failures_fail_the_collector(self):
        with self.assertRaises(RuntimeError):
            self.collect(error=ArmError(403, "denied"))

    def test_merges_into_advisor_and_estimates_savings(self):
        util = self.collect(points(2.0, 9.0))[0].findings[0]
        advisor = finding("Right-size or shutdown underutilized virtual machines", VM, pillar=Pillar.COST)
        merged = merge_findings([CollectorOutput([advisor]), CollectorOutput([util])], {VM.lower(): 200.0}, "USD")
        self.assertEqual([f.source for f in merged], [Source.ADVISOR])
        self.assertEqual(merged[0].evidence["utilization"]["peak"], 9.0)
        alone = merge_findings([CollectorOutput([self.collect(points(2.0, 9.0))[0].findings[0]])], {VM.lower(): 200.0}, "USD")
        self.assertEqual(alone[0].monthly_savings, 100.0)


class RegionScopeTests(unittest.TestCase):
    def test_region_filter_keeps_global_and_counts_all_regions(self):
        east, west = rid("rg1", "a"), rid("rg1", "b")
        inventory = Inventory(counts={f"{SUB}|rg1|t|eastus2": 2, f"{SUB}|rg1|t|westus": 3, f"{SUB}||t|global": 1})
        scoped = inventory.filtered({"eastus2"})
        self.assertEqual(scoped.resource_types, {"t": 3})
        self.assertEqual(inventory.region_counts(), {"eastus2": 2, "westus": 3, "global": 1})
        merged = merge_findings([CollectorOutput([finding("x", east), finding("y", west)])], {}, None,
                                {east.lower(): "eastus2", west.lower(): "westus"}, {"eastus2"})
        self.assertEqual([f.location for f in merged], ["eastus2"])

    def test_scope_validation(self):
        self.assertEqual(ScanScope(regions=["East US 2"]).regions, ["eastus2"])
        with self.assertRaises(ValueError):
            ScanScope(subscription_ids=["not-a-guid"])


class ApplicationScopeTests(unittest.TestCase):
    def test_subscription_region_and_type_scoping(self):
        other = "00000000-0000-0000-0000-000000000002"
        web = f"/subscriptions/{SUB}/resourceGroups/rg1/providers/Microsoft.Web/sites/web".lower()
        db = f"/subscriptions/{SUB}/resourceGroups/rg1/providers/Microsoft.Sql/servers/db".lower()
        far = f"/subscriptions/{other}/resourceGroups/rg2/providers/Microsoft.Web/sites/web2".lower()
        apps = [
            Application(name="Sub web", subscriptions=[SUB], resource_types=["microsoft.web/sites"]),
            Application(name="East", regions=["eastus2"]),
        ]
        index = AppIndex(apps, {}, {web: "eastus2", db: "westus", far: "eastus2"})
        self.assertEqual([a.name for a in index.apps_for(web)], ["Sub web", "East"])
        self.assertEqual([a.name for a in index.apps_for(db)], [])
        self.assertEqual([a.name for a in index.apps_for(far)], ["East"])
        scan = scan_with([], resource_inventory={f"{SUB}|rg1|microsoft.web/sites|eastus2": 2, f"{SUB}|rg1|microsoft.sql/servers|westus": 1,
                                                 f"{other}|rg2|microsoft.web/sites|eastus2": 4})
        self.assertEqual(application_footprint(scan, index, apps[0])["resources"], 2)
        self.assertEqual(application_footprint(scan, index, apps[1])["resources"], 6)

    def test_application_needs_scope(self):
        with self.assertRaises(ValueError):
            Application(name="Empty")


class TrackingTests(unittest.TestCase):
    def setUp(self):
        self.a, self.b = finding("Enable backup", rid("rg1", "a")), finding("Enable backup", rid("rg1", "b"))

    def test_reasons_and_review_dates(self):
        records = {}
        with self.assertRaises(ValueError):
            set_status(records, [self.a], Status.DISMISSED)
        with self.assertRaises(ValueError):
            set_status(records, [self.a], Status.FIXED, review_by=date.today())
        with self.assertRaises(ValueError):
            set_status(records, [self.a], Status.RESOLVED)
        set_status(records, [self.a], Status.ACCEPTED_RISK, "DR standby", "me", date.today() - timedelta(days=1))
        self.assertEqual(records[self.a.id].effective_status(), Status.OPEN)  # review date passed

    def test_suppressed_findings_leave_views(self):
        scan = scan_with([self.a, self.b])
        records = {}
        set_status(records, [self.a], Status.ACCEPTED_RISK, "Known", "me")
        self.assertEqual([f.id for f in visible_findings(scan, records).findings], [self.b.id])
        self.assertEqual(len(visible_findings(scan, records, include_suppressed=True).findings), 2)

    def test_scan_verifies_fixes(self):
        records = {}
        set_status(records, [self.a, self.b], Status.FIXED, "Patched", "me")
        later = datetime.now(timezone.utc) + timedelta(minutes=5)
        scan = scan_with([self.b]).model_copy(update={"started_at": later, "completed_at": later, "scan_id": "scan-2"})
        changed = reconcile(records, scan)
        self.assertEqual({r.finding_id: r.status for r in changed}, {self.a.id: Status.RESOLVED, self.b.id: Status.OPEN})
        self.assertEqual(records[self.a.id].resolved_in_scan, "scan-2")
        back = scan_with([self.a]).model_copy(update={"scan_id": "scan-3"})
        self.assertEqual(reconcile(records, back)[0].status, Status.OPEN)

    def test_out_of_scope_findings_are_not_resolved(self):
        records = {}
        set_status(records, [self.a], Status.IN_PROGRESS, "", "me")
        other_sub = scan_with([]).model_copy(update={"subscription_ids": ["00000000-0000-0000-0000-000000000009"]})
        self.assertEqual(reconcile(records, other_sub), [])
        other_region = scan_with([], regions=["westus"], resource_locations={self.a.resource_id.lower(): "eastus2"})
        self.assertEqual(reconcile(records, other_region), [])

    def test_file_store_round_trip_and_reconcile(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = store.FileStore(Path(tmp))
            records = {}
            asyncio.run(files.save_tracking_records(set_status(records, [self.a], Status.FIXED, "", "me")))
            later = datetime.now(timezone.utc) + timedelta(minutes=1)
            asyncio.run(files.save_scan_and_reconcile(scan_with([]).model_copy(update={"started_at": later, "completed_at": later})))
            loaded = asyncio.run(files.load_tracking())
        self.assertEqual(loaded[self.a.id].status, Status.RESOLVED)
        self.assertEqual(loaded[self.a.id].history[-1]["status"], "Fixed")


class CostTests(unittest.TestCase):
    def test_one_subscription_without_cost_data_keeps_the_others(self):
        from waf.collectors import cost

        new_sub = "00000000-0000-0000-0000-000000000009"

        class Arm:
            async def post(self, url, body, api_version=None):
                if new_sub in url:
                    raise ArmError(404, "GetAzureSubscriptionsById returns null")
                return {"properties": {"columns": [{"name": "Cost"}, {"name": "ResourceId"}, {"name": "ServiceName"}, {"name": "Currency"}],
                                       "rows": [[10.0, VM, "Virtual Machines", "USD"]]}}

        data = asyncio.run(cost.collect(Arm(), [SUB, new_sub]))
        self.assertEqual((data.summary.total, len(data.failed)), (10.0, 1))
        with self.assertRaises(ArmError):
            asyncio.run(cost.collect(Arm(), [new_sub]))


class FakeAccessArm:
    def __init__(self, roles_by_principal, denied=()):
        self.roles, self.denied = roles_by_principal, set(denied)

    async def get(self, url, api_version=None):
        if url.startswith("/subscriptions?"):
            return {"value": [{"subscriptionId": SUB.upper(), "displayName": "Demo", "state": "Enabled"}]}
        sub = url.split("/")[2]
        if sub in self.denied:
            raise ArmError(403, "denied")
        principal = url.split("principalId eq '")[1].rstrip("'")
        return {"value": [{"properties": {"roleDefinitionId": f"/providers/x/roleDefinitions/{r}", "scope": scope}}
                          for r, scope in self.roles.get(principal, [])]}


class AccessTests(unittest.TestCase):
    READER, SECURITY, COST = list(access.SCAN_ROLES)

    def test_report_and_commands(self):
        arm = FakeAccessArm({
            "dash": [(r, f"/subscriptions/{SUB}") for r in access.SCAN_ROLES],
            "agent": [(self.READER, "/providers/Microsoft.Management/managementGroups/root"),
                      (self.SECURITY, f"/subscriptions/{SUB}/resourceGroups/rg1")],  # resource-group scope doesn't count
        })
        report = asyncio.run(access.scope_report(arm, [SUB], {"dashboard": "dash", "agent": "agent"}))
        [row] = report["subscriptions"]
        self.assertTrue(row["selected"])
        self.assertEqual(row["identities"]["dashboard"]["status"], "ready")
        self.assertEqual(row["identities"]["agent"]["missing"], ["Security Reader", "Cost Management Reader"])
        self.assertEqual(len(row["commands"]), 2)
        self.assertIn("--assignee-object-id agent", row["commands"][0])

    def test_unreadable_subscription(self):
        other = "00000000-0000-0000-0000-000000000009"
        result = asyncio.run(access.check_access(FakeAccessArm({}, denied=[other]), other, {"dashboard": "d", "agent": "a"}))
        self.assertEqual(result["identities"]["dashboard"]["status"], "no access")
        self.assertEqual(len(result["commands"]), 6)
        self.assertFalse(result["ready"])
        self.assertEqual(access.missing_roles({"8e3af657-a8ff-443c-a75c-2fe8c4bcb635"}), [])


if __name__ == "__main__":
    unittest.main()
