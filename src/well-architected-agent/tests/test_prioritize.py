import asyncio
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from waf import store
from waf.applications import AppIndex, application_footprint, discover
from waf.collectors.inventory import clean_tags
from waf.models import CostSummary, Finding, Pillar, ScanResult, Severity, Source, make_finding_id, parse_resource_id
from waf.prioritize import (
    VULNERABLE_PACKAGES_TITLE,
    application_report,
    architecture_insights,
    cost_target_progress,
    rank_recommendations,
)
from waf.profile import Application, Criticality, PillarGoal, Priority, Profile
from waf.remediation import bicep_type, read_only_properties, remediation_context, trim_config
from waf.themes import effects_for, effort_for, theme_for

SUB = "00000000-0000-0000-0000-000000000001"


def rid(group: str, name: str, rtype: str = "Microsoft.Storage/storageAccounts") -> str:
    return f"/subscriptions/{SUB}/resourceGroups/{group}/providers/{rtype}/{name}"


def finding(title, resource_id, pillar=Pillar.RELIABILITY, severity=Severity.HIGH, source=Source.ADVISOR, rule_id=None, **extra):
    parts = parse_resource_id(resource_id)
    rule_id = rule_id or title
    return Finding(
        id=make_finding_id(source, rule_id, resource_id), pillar=pillar, severity=severity, source=source, title=title,
        rule_id=rule_id, resource_id=resource_id, resource_name=parts["resource_name"], resource_type=parts["resource_type"],
        resource_group=parts["resource_group"], subscription_id=SUB, **extra,
    )


def scan_with(findings, **extra) -> ScanResult:
    now = datetime.now(timezone.utc)
    return ScanResult(scan_id="scan-test", started_at=now, completed_at=now, subscription_ids=[SUB], findings=findings, **extra)


class ProfileTests(unittest.TestCase):
    def test_defaults_and_round_trip(self):
        profile = Profile()
        self.assertTrue(profile.is_default())
        self.assertEqual(len(profile.active_pillars()), 5)
        profile.goals[Pillar.PERFORMANCE] = PillarGoal(priority=Priority.OFF)
        profile.applications.append(Application(name="Shop", resource_groups=[" rg-shop ", "rg-shop", ""]))
        self.assertFalse(profile.is_default())
        self.assertEqual(profile.applications[0].resource_groups, ["rg-shop"])
        self.assertNotIn(Pillar.PERFORMANCE, profile.active_pillars())
        with tempfile.TemporaryDirectory() as tmp:
            file_store = store.FileStore(Path(tmp))
            asyncio.run(file_store.save_profile(profile))
            loaded = asyncio.run(file_store.load_profile(bundled=Path(tmp) / "missing.json"))
        self.assertEqual(loaded.goal(Pillar.PERFORMANCE).priority, Priority.OFF)
        self.assertIsNotNone(loaded.application("SHOP"))

    def test_partial_goals_are_completed(self):
        profile = Profile.model_validate({"goals": {"Security": {"priority": "High"}}})
        self.assertEqual(profile.goal(Pillar.SECURITY).priority, Priority.HIGH)
        self.assertEqual(profile.goal(Pillar.COST).priority, Priority.MEDIUM)

    def test_bundled_profile_seeds_the_store(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundled = Path(tmp) / "bundled.json"
            bundled.write_text(Profile(cost_reduction_target_percent=30).model_dump_json(), encoding="utf-8")
            file_store = store.FileStore(Path(tmp) / "session")
            self.assertEqual(asyncio.run(file_store.load_profile(bundled)).cost_reduction_target_percent, 30)
            asyncio.run(file_store.save_profile(Profile(cost_reduction_target_percent=10)))
            self.assertEqual(asyncio.run(file_store.load_profile(bundled)).cost_reduction_target_percent, 10)


class ApplicationTests(unittest.TestCase):
    def setUp(self):
        self.tags = {
            f"/subscriptions/{SUB}/resourcegroups/rg-data": {"Workload": "Data"},
            rid("rg-misc", "tagged").lower(): {"app": "shop"},
        }
        self.shop = Application(name="Shop", resource_groups=["RG-Shop"], tags={"app": "shop"})
        self.data = Application(name="Data", tags={"workload": "*"}, criticality=Criticality.MISSION_CRITICAL)
        self.index = AppIndex([self.shop, self.data], self.tags)

    def test_matches_groups_resource_tags_and_group_tags(self):
        self.assertEqual(self.index.apps_for(rid("rg-shop", "a")), [self.shop])
        self.assertEqual(self.index.apps_for(rid("rg-misc", "tagged")), [self.shop])
        self.assertEqual(self.index.apps_for(rid("rg-data", "b")), [self.data])
        self.assertEqual(self.index.apps_for(rid("rg-misc", "other")), [])
        self.assertEqual(self.index.apps_for(f"/subscriptions/{SUB}"), [])

    def test_footprint_and_discovery(self):
        scan = scan_with(
            [finding("x", rid("rg-shop", "a"))],
            resource_groups={"rg-shop": 4, "rg-data": 2, "rg-misc": 5, "networkwatcherrg": 9},
            resource_tags=self.tags,
            resource_costs={rid("rg-shop", "a").lower(): 10.0, rid("rg-misc", "tagged").lower(): 2.5},
        )
        footprint = application_footprint(scan, self.index, self.shop)
        self.assertEqual((footprint["resources"], footprint["spend_last_30_days"]), (5, 12.5))
        self.assertEqual(application_footprint(scan, self.index, self.data)["resources"], 2)
        suggestions = discover(scan, Profile(applications=[self.shop]))
        groups = {g["resource_group"]: g for g in suggestions["resource_group_candidates"]}
        self.assertNotIn("networkwatcherrg", groups)
        self.assertNotIn("rg-data", groups)  # below the minimum size
        self.assertTrue(groups["rg-shop"]["already_defined"])
        self.assertIn({"tag": "Workload", "value": "Data", "resources": 2}, suggestions["tag_candidates"])

    def test_clean_tags(self):
        self.assertEqual(clean_tags({"hidden-title": "x", "env": "p" * 500}), {"env": "p" * 200})
        self.assertEqual(clean_tags(None), {})


class ThemeTests(unittest.TestCase):
    def test_theme_assignment(self):
        cases = {
            "(Preview) Review unattached disks and decide whether you still need them": "idle-resources",
            "Consider purchasing a savings plan to unlock lower prices": "commitment-discounts",
            "Basic SKU is being retired": "lifecycle",
            "Update openssl": "patching-maintenance",
            "Service Principals should not be assigned with administrative roles": "identity-access",
            "Enable Soft Delete to protect your blob data": "backup-dr",
            "Use Standard SKU and Zone-Redundant IPs when applicable": "zone-resilience",
            "Enable Virtual Network Flow Logs": "monitoring",
            "Storage account should use a private link connection": "network-exposure",
            "VM OS disk uses Standard HDD": "scalability",
            "Plan for backend maintenance by using connection draining": "self-healing",
            "Ensure Time-To-Live (TTL) is set appropriately to ensure RTOs can be met": "dns-failover",
            "Store configuration as app settings for Web Sites": "configuration",
        }
        for title, expected in cases.items():
            with self.subTest(title=title):
                self.assertEqual(theme_for(finding(title, rid("rg", "a"))).id, expected)

    def test_effects_and_effort(self):
        zone = finding("Enable zone redundancy", rid("rg", "a"))
        effects = effects_for(zone, theme_for(zone))
        self.assertEqual((effects[Pillar.RELIABILITY], effects[Pillar.COST]), (1, -1))
        downsize = finding("Right-size underutilized VM", rid("rg", "a"), pillar=Pillar.COST)
        self.assertEqual(effects_for(downsize, theme_for(downsize)), {Pillar.COST: 1, Pillar.PERFORMANCE: -1})
        defender = finding("Enable private link", rid("rg", "a"), source=Source.DEFENDER, evidence={"implementation_effort": "Low"})
        self.assertEqual(effort_for(defender, theme_for(defender)), ("Low", "Microsoft Defender for Cloud"))
        self.assertEqual(effort_for(zone, theme_for(zone))[0], "High")


class PrioritizeTests(unittest.TestCase):
    def setUp(self):
        self.idle = [finding("Review virtual network gateways with no connections", rid("rg-net", f"gw{i}", "Microsoft.Network/virtualNetworkGateways"),
                             pillar=Pillar.COST, monthly_savings=150.0) for i in range(2)]
        self.zone = [finding("Enable zone redundancy for storage accounts", rid("rg-shop" if i == 0 else "rg-other", f"st{i}")) for i in range(4)]
        self.vulns = [finding(f"Update {pkg}", rid("rg-shop", "web", "Microsoft.Web/sites"), pillar=Pillar.SECURITY,
                              source=Source.DEFENDER, rule_id=pkg) for pkg in ("openssl", "curl", "zlib")]
        self.scan = scan_with(
            self.idle + self.zone + self.vulns,
            resource_groups={"rg-shop": 3, "rg-net": 2, "rg-other": 3},
            resource_costs={rid("rg-shop", "st0").lower(): 20.0},
            cost=CostSummary(currency="USD", period_start="2026-01-01", period_end="2026-01-31", total=1000.0),
        )

    def test_vulnerable_packages_are_one_recommendation(self):
        ranked = rank_recommendations(self.scan, Profile())
        vuln = next(item for item in ranked if item["recommendation"] == VULNERABLE_PACKAGES_TITLE)
        self.assertEqual(vuln["affected_resources"], 1)
        self.assertIn("3 findings in total", vuln["why"])

    def test_goals_change_order_and_off_excludes(self):
        cost_first = Profile(goals={Pillar.COST: PillarGoal(priority=Priority.HIGH), Pillar.RELIABILITY: PillarGoal(priority=Priority.LOW)})
        self.assertEqual(rank_recommendations(self.scan, cost_first)[0]["pillar"], "Cost Optimization")
        reliability_first = Profile(goals={Pillar.COST: PillarGoal(priority=Priority.LOW), Pillar.RELIABILITY: PillarGoal(priority=Priority.HIGH)})
        self.assertEqual(rank_recommendations(self.scan, reliability_first)[0]["pillar"], "Reliability")
        no_security = Profile(goals={Pillar.SECURITY: PillarGoal(priority=Priority.OFF)})
        self.assertFalse(any(item["pillar"] == "Security" for item in rank_recommendations(self.scan, no_security)))

    def test_tradeoff_conflicts_with_high_goals(self):
        profile = Profile(goals={Pillar.COST: PillarGoal(priority=Priority.HIGH, objective="Cut spend 20%")})
        zone = next(item for item in rank_recommendations(self.scan, profile) if item["theme"] == "Zone and region redundancy")
        self.assertEqual(zone["tradeoffs"]["conflicts_with_goals"], [{"pillar": "Cost Optimization", "objective": "Cut spend 20%"}])
        self.assertIn("Reliability", zone["tradeoffs"]["improves"])
        self.assertEqual(zone["affected_resources_monthly_cost"], 20.0)
        self.assertFalse(zone["quick_win"])

    def test_criticality_boost_is_proportional(self):
        mission = Application(name="Shop", resource_groups=["rg-shop"], criticality=Criticality.MISSION_CRITICAL)
        base = {item["rule_id"]: item["score"] for item in rank_recommendations(self.scan, Profile())}
        boosted = {item["rule_id"]: item for item in rank_recommendations(self.scan, Profile(applications=[mission]))}
        zone_key = "Enable zone redundancy for storage accounts"
        # One of four affected resources is mission-critical: a modest boost, not the full 2x.
        self.assertTrue(base[zone_key] < boosted[zone_key]["score"] < base[zone_key] * 1.5)
        self.assertEqual(boosted[zone_key]["applications"], ["Shop"])
        self.assertEqual(len(rank_recommendations(self.scan, Profile(applications=[mission]), application="shop")), 2)

    def test_quick_wins(self):
        quick = rank_recommendations(self.scan, Profile(), quick_wins_only=True)
        self.assertTrue(quick and all(item["effort"] == "Low" and item["impact"] == "High" for item in quick))

    def test_workload_lens_filters_types_and_weights_pillars(self):
        zone_key = "Enable zone redundancy for storage accounts"
        base = {item["rule_id"]: item for item in rank_recommendations(self.scan, Profile())}
        data = rank_recommendations(self.scan, Profile(), lens="data")
        self.assertEqual([item["rule_id"] for item in data], [zone_key])
        self.assertAlmostEqual(data[0]["score"], base[zone_key]["score"] * 1.25, delta=0.1)
        self.assertIn("Data platform lens: Reliability weighted x1.25", data[0]["why"])
        mission = {item["rule_id"]: item for item in rank_recommendations(self.scan, Profile(), lens="Lens.mission_critical")}
        self.assertEqual(set(mission), set(base))
        cost_key = "Review virtual network gateways with no connections"
        self.assertEqual(mission[cost_key]["score"], base[cost_key]["score"])
        with self.assertRaisesRegex(ValueError, "Unknown lens"):
            rank_recommendations(self.scan, Profile(), lens="nope")

    def test_application_and_architecture_views(self):
        profile = Profile(applications=[Application(name="Shop", resource_groups=["rg-shop"])], cost_reduction_target_percent=50)
        report = application_report(self.scan, profile)
        self.assertEqual(report["applications"][0]["findings"], 4)
        self.assertEqual(report["unassigned_findings"], 5)
        self.assertIn("error", application_report(self.scan, profile, "missing"))
        themes = {t["theme_id"]: t for t in architecture_insights(self.scan, profile)}
        self.assertEqual(themes["zone-resilience"]["resources"], 4)
        self.assertEqual(themes["idle-resources"]["estimated_monthly_savings"], 300.0)
        progress = cost_target_progress(self.scan, profile)
        self.assertEqual((progress["identified_percent"], progress["gap_percent"]), (30.0, 20.0))
        self.assertIsNone(cost_target_progress(self.scan, Profile()))


class FakeArm:
    def __init__(self):
        self.gets = 0

    async def resource_graph(self, query, subscription_ids, **_):
        if "virtualNetworkGateways" in query:
            return []
        return [{"id": rid("rg-shop", "st0"), "name": "st0", "type": "microsoft.storage/storageaccounts", "sku": {"name": "Standard_LRS"},
                 "properties": {"provisioningState": "Succeeded", "creationTime": "2026", "minimumTlsVersion": "TLS1_2",
                                "blob": "x" * 9000}}]

    async def get(self, url, api_version=None):
        self.gets += 1
        return {"namespace": "Microsoft.Storage", "resourceTypes": [
            {"resourceType": "storageAccounts", "apiVersions": ["2027-01-01-preview", "2025-06-01", "2026-01-01"]}]}


class RemediationTests(unittest.TestCase):
    def test_trim_and_read_only(self):
        config = trim_config({"properties": {"big": "y" * 20000, "list": list(range(40)), "provisioningState": "Succeeded"}}, limit=2000)
        self.assertTrue(config["properties"]["big"].startswith("y" * 300) or config["properties"]["big"].startswith("<omitted"))
        self.assertEqual(len(config["properties"]["list"]), 16)
        self.assertEqual(read_only_properties(config), ["provisioningState"])

    def test_context_uses_live_config_and_stable_api(self):
        scan = scan_with([finding("Enable zone redundancy", rid("rg-shop", f"st{i}")) for i in range(3)])
        arm = FakeArm()
        context = asyncio.run(remediation_context(arm, scan, scan.findings[0]))
        self.assertEqual(context["bicep_resource_type"], "Microsoft.Storage/storageAccounts@2026-01-01")
        self.assertEqual(context["recent_stable_api_versions"], ["2026-01-01", "2025-06-01"])
        self.assertEqual(context["current_configuration"]["sku"], {"name": "Standard_LRS"})
        self.assertEqual(context["likely_read_only_properties"], ["creationTime", "provisioningState"])
        self.assertEqual(context["affected_resources_total"], 3)
        self.assertLessEqual(len(str(context["current_configuration"])), 9000)
        asyncio.run(bicep_type(arm, SUB, "microsoft.storage/STORAGEACCOUNTS"))
        self.assertEqual(arm.gets, 1)  # cached per resource type

    def test_subscription_level_finding_has_no_config(self):
        scan = scan_with([finding("Privileged roles should not have permanent access", f"/subscriptions/{SUB}", pillar=Pillar.SECURITY)])
        context = asyncio.run(remediation_context(FakeArm(), scan, scan.findings[0]))
        self.assertIsNone(context["current_configuration"])
        self.assertNotIn("bicep_resource_type", context)


if __name__ == "__main__":
    unittest.main()
