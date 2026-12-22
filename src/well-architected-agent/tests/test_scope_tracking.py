import asyncio
import os
import tempfile
import unittest
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from tests.test_prioritize import SUB, finding, rid, scan_with
from waf import access, config, store
from waf.applications import AppIndex, application_footprint
from waf.arm import ArmError
from waf.collectors.inventory import Inventory
from waf.profile import Application, Profile, ScanScope
from waf.scanner import merge_findings
from waf.collectors import CollectorOutput
from waf.tracking import Status, set_status, reconcile, visible_findings

VM = f"/subscriptions/{SUB}/resourceGroups/rg-app/providers/Microsoft.Compute/virtualMachines/vm1"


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
    def __init__(self, roles_by_principal, denied=(), groups=None):
        self.roles, self.denied = roles_by_principal, set(denied)
        # Management group ID -> (display name, ancestor IDs nearest first, subscription IDs); None = not readable.
        self.groups = groups or {}

    async def get(self, url, api_version=None):
        if url.startswith("/subscriptions?"):
            return {"value": [{"subscriptionId": SUB.upper(), "displayName": "Demo", "state": "Enabled"}]}
        if url.startswith("/providers/Microsoft.Management/managementGroups?"):
            return {"value": [{"name": mg, "properties": {"displayName": g[0]}} for mg, g in self.groups.items() if g]}
        if url.startswith("/providers/Microsoft.Management/managementGroups/"):
            mg = url.split("/")[4].split("?")[0]
            if not self.groups.get(mg):
                raise ArmError(403, "denied")
            name, ancestors, _ = self.groups[mg]
            if "roleAssignments" not in url:
                return {"properties": {"displayName": name, "path": [{"name": a} for a in reversed(ancestors)]}}
        else:
            sub = url.split("/")[2]
            if sub in self.denied:
                raise ArmError(403, "denied")
        principal = url.split("principalId eq '")[1].rstrip("'")
        return {"value": [{"properties": {"roleDefinitionId": f"/providers/x/roleDefinitions/{r}", "scope": scope}}
                          for r, scope in self.roles.get(principal, [])]}

    async def resource_graph(self, query, subscription_ids, management_groups=None, **_):
        [mg] = management_groups
        return [{"subscriptionId": s, "name": s} for s in self.groups[mg][2]]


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

    def test_management_group_access(self):
        mg_path = "/providers/Microsoft.Management/managementGroups"
        arm = FakeAccessArm({
            # Reader, Security Reader, Cost Management Reader on an ancestor group cover the child group.
            "dash": [(r, f"{mg_path}/Contoso") for r in access.SCAN_ROLES],
            # Roles on a group below the checked one don't cover it.
            "agent": [(self.READER, f"{mg_path}/prod"), (self.SECURITY, f"{mg_path}/platform")],
        }, groups={"platform": ("Platform", ["contoso"], [SUB]), "prod": None})
        result = asyncio.run(access.check_management_group(arm, "platform", {"dashboard": "dash", "agent": "agent"}))
        self.assertEqual(result["name"], "Platform")
        self.assertEqual(result["subscriptions"], [{"subscription_id": SUB, "name": SUB}])
        self.assertEqual(result["identities"]["dashboard"]["status"], "ready")
        self.assertEqual(result["identities"]["agent"]["missing"], ["Reader", "Cost Management Reader"])
        self.assertTrue(all(c.endswith(f"--scope {mg_path}/platform") for c in result["commands"]))

        hidden = asyncio.run(access.check_management_group(arm, "prod", {"dashboard": "dash", "agent": "agent"}))
        self.assertEqual(hidden["identities"]["dashboard"]["status"], "no access")
        self.assertEqual(len(hidden["commands"]), 6)

        report = asyncio.run(access.scope_report(arm, [SUB], {"dashboard": "dash", "agent": "agent"}, ["platform"]))
        self.assertEqual([g["management_group_id"] for g in report["management_groups"]], ["platform"])
        self.assertEqual(report["available_management_groups"], [{"management_group_id": "platform", "name": "Platform"}])

    def test_management_group_scope(self):
        scope = ScanScope(management_group_ids=["Contoso", "contoso", "prod-(eu).1"])
        self.assertEqual(scope.management_group_ids, ["Contoso", "prod-(eu).1"])
        with self.assertRaises(ValueError):
            ScanScope(management_group_ids=["contoso/../x"])
        with mock.patch.dict(os.environ, {"WAF_SUBSCRIPTION_IDS": SUB}):
            # Selecting only management groups replaces the deployment default instead of adding to it.
            self.assertEqual(config.scan_scope(Profile(scope=scope))[0], [])
            self.assertEqual(config.scan_scope(Profile())[0], [SUB])


if __name__ == "__main__":
    unittest.main()
