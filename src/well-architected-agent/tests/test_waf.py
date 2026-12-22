import asyncio
import unittest
from datetime import date, timedelta

import httpx

from waf.arm import retry_delay
from waf.collectors import CollectorOutput, advisor, aprl, cost, defender, rules
from waf.dedupe import find_duplicate, similar_titles
from waf.models import Finding, Pillar, Severity, Source, clean_text, make_finding_id, parse_resource_id
from waf.scanner import merge_findings, run_scan
from waf.summary import build_summary, filter_findings, group_findings

SUB = "00000000-0000-0000-0000-000000000001"
STORAGE_ID = f"/subscriptions/{SUB}/resourceGroups/rg-app/providers/Microsoft.Storage/storageAccounts/stapp"
DISK_ID = f"/subscriptions/{SUB}/resourceGroups/rg-app/providers/Microsoft.Compute/disks/disk1"


def finding(source, title, resource_id=STORAGE_ID, pillar=Pillar.RELIABILITY, severity=Severity.HIGH, rule_id=None, **extra):
    rule_id = rule_id or title
    parts = parse_resource_id(resource_id)
    return Finding(
        id=make_finding_id(source, rule_id, resource_id), pillar=pillar, severity=severity, source=source,
        title=title, rule_id=rule_id, resource_id=resource_id, resource_name=parts["resource_name"],
        resource_type=parts["resource_type"], resource_group=parts["resource_group"], **extra,
    )


class ParseResourceIdTests(unittest.TestCase):
    def test_resource(self):
        parts = parse_resource_id(STORAGE_ID)
        self.assertEqual(parts["subscription_id"], SUB)
        self.assertEqual(parts["resource_group"], "rg-app")
        self.assertEqual(parts["resource_type"], "Microsoft.Storage/storageAccounts")
        self.assertEqual(parts["resource_name"], "stapp")

    def test_child_and_extension_resources(self):
        child = parse_resource_id(f"/subscriptions/{SUB}/resourceGroups/rg/providers/Microsoft.Sql/servers/s1/databases/db1")
        self.assertEqual((child["resource_type"], child["resource_name"]), ("Microsoft.Sql/servers/databases", "db1"))
        nested = parse_resource_id(f"{STORAGE_ID}/providers/Microsoft.Security/assessments/abc")
        self.assertEqual(nested["resource_type"], "Microsoft.Security/assessments")

    def test_subscription_and_group_scopes(self):
        self.assertEqual(parse_resource_id(f"/subscriptions/{SUB}")["resource_type"], "Microsoft.Resources/subscriptions")
        self.assertEqual(parse_resource_id(f"/subscriptions/{SUB}/resourceGroups/rg")["resource_name"], "rg")
        self.assertEqual(parse_resource_id("not-an-id")["resource_type"], "")


class NormalizerTests(unittest.TestCase):
    def test_advisor_savings_formats(self):
        self.assertEqual(advisor.monthly_savings({"savingsAmount": "36", "savingsCurrency": "USD"}, None), (36.0, "USD"))
        self.assertEqual(advisor.monthly_savings({"annualSavingsAmount": "120"}, None)[0], 10.0)
        daily, currency = advisor.monthly_savings({}, {"providerCurrency": "USD", "retail": {"dailyPotentialSavings": 1.2}})
        self.assertAlmostEqual(daily, 36.5)
        self.assertEqual(currency, "USD")
        self.assertEqual(advisor.monthly_savings({}, None), (None, None))

    def test_advisor_row(self):
        row = {
            "id": f"{DISK_ID}/providers/Microsoft.Advisor/recommendations/abc", "subscriptionId": SUB,
            "category": "Cost", "impact": "Medium", "problem": "Review unattached disks", "solution": "Delete it",
            "resourceId": "", "recommendationTypeId": "t1", "savings": {"retail": {"dailyPotentialSavings": 0.1}},
        }
        result = advisor.to_finding(row)
        self.assertEqual(result.pillar, Pillar.COST)
        self.assertEqual(result.resource_id, DISK_ID)
        self.assertEqual(result.resource_name, "disk1")
        self.assertEqual(result.monthly_savings, 3.04)
        self.assertIsNone(advisor.to_finding({**row, "category": "Unknown"}))

    def test_defender_row(self):
        row = {
            "name": "a1", "subscriptionId": SUB, "resourceId": STORAGE_ID, "displayName": "Update apt",
            "severity": "Low", "riskLevel": "Critical", "remediation": "Step 1<br/>&emsp;a. Do it",
            "portalLink": "portal.azure.com/#blade/x",
        }
        result = defender.to_finding(row)
        self.assertEqual((result.pillar, result.severity), (Pillar.SECURITY, Severity.HIGH))
        self.assertEqual(result.recommendation, "Step 1\na. Do it")
        self.assertEqual(result.learn_more_url, "https://portal.azure.com/#blade/x")

    def test_aprl_control_mapping_and_evidence(self):
        rule = {"guid": "g1", "description": "Use NAT gateway", "control": "Scalability", "impact": "High",
                "resource_type": "Microsoft.Network/virtualNetworks", "learn_more": [{"name": "x", "url": "https://l"}]}
        result = aprl.to_finding(rule, {"recommendationId": "g1", "name": "vnet1", "id": STORAGE_ID, "tags": None, "param1": "SKU: Basic", "param2": ""})
        self.assertEqual(result.pillar, Pillar.PERFORMANCE)
        self.assertEqual(result.evidence, {"param1": "SKU: Basic"})
        rules_ = [{"resource_type": "Microsoft.Storage/storageAccounts", "advisor_recommendation_type_id": None},
                  {"resource_type": "Microsoft.Storage/storageAccounts", "advisor_recommendation_type_id": "x"},
                  {"resource_type": "Microsoft.Web/sites", "advisor_recommendation_type_id": None}]
        self.assertEqual(len(aprl.applicable_rules(rules_, {"microsoft.storage/storageaccounts": 2})), 1)

    def test_bundled_aprl_rules_load(self):
        source, bundled = aprl.load_rules()
        self.assertEqual(source.get("license"), "MIT")
        self.assertTrue(bundled and all(rule["query"] and rule["guid"] for rule in bundled))

    def test_clean_text_truncates(self):
        self.assertEqual(clean_text("<b>hi</b>   there"), "hi there")
        self.assertEqual(len(clean_text("x" * 50, limit=10)), 10)


class CostTests(unittest.TestCase):
    def test_summarize(self):
        rows = [[5.0, DISK_ID, "Storage", "USD"], [10.0, STORAGE_ID, "Storage", "USD"], [1.0, "", "Support", "USD"]]
        data = cost.summarize(rows, ["Cost", "ResourceId", "ServiceName", "Currency"], date(2026, 1, 1), date(2026, 1, 31))
        self.assertEqual(data.summary.total, 16.0)
        self.assertEqual(data.summary.by_service[0].name, "Storage")
        self.assertEqual(data.summary.by_resource_group[0].name, "rg-app")
        self.assertEqual(data.summary.top_resources[0].name, "stapp")
        self.assertEqual(data.by_resource[DISK_ID.lower()], 5.0)

    def test_missing_cost_column(self):
        with self.assertRaises(ValueError):
            cost.summarize([], ["ResourceId"], date(2026, 1, 1), date(2026, 1, 2))


class RetryDelayTests(unittest.TestCase):
    def test_headers(self):
        self.assertTrue(7 <= retry_delay(httpx.Headers({"Retry-After": "7"}), 0) < 8)
        self.assertEqual(retry_delay(httpx.Headers({"x-ms-user-quota-resets-after": "00:00:03"}), 0), 3.5)
        self.assertEqual(retry_delay(httpx.Headers({"Retry-After": "999"}), 0), 60.0)
        self.assertLessEqual(retry_delay(httpx.Headers(), 1), 5.0)

    def test_cost_management_waits_for_longest_header(self):
        headers = httpx.Headers({
            "x-ms-ratelimit-microsoft.costmanagement-clienttype-retry-after": "30",
            "x-ms-ratelimit-microsoft.costmanagement-entity-retry-after": "5",
        })
        self.assertTrue(30 <= retry_delay(headers, 0) < 31)


class DedupeAndMergeTests(unittest.TestCase):
    def test_similar_titles(self):
        storage_words = {"storage", "account"}
        self.assertTrue(similar_titles("Ensure that storage accounts are zone or region redundant",
                                       "Enable zone redundancy for storage accounts to improve high availability", storage_words))
        self.assertFalse(similar_titles("Key vaults should have purge protection enabled",
                                        "Azure Key Vault API versions prior to 2026-02-01 are being retired", {"key", "vault"}))
        self.assertTrue(similar_titles("Enable Health check for App Services", "Enable Health check for App Service"))

    def test_resource_type_words_are_ignored(self):
        vnet = f"/subscriptions/{SUB}/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/v1"
        primary = finding(Source.ADVISOR, "Manage virtual network with IP Address Manager", vnet, Pillar.OPERATIONAL_EXCELLENCE)
        candidate = finding(Source.APRL, "Enable Virtual Network Flow Logs", vnet, Pillar.OPERATIONAL_EXCELLENCE)
        self.assertIsNone(find_duplicate(candidate, [primary]))

    def test_merge_dedupes_enriches_and_ranks(self):
        adv = finding(Source.ADVISOR, "Enable zone redundancy for storage accounts", severity=Severity.MEDIUM)
        dup = finding(Source.APRL, "Ensure that storage accounts are zone or region redundant", rule_id="g1")
        covered_rule = finding(Source.RULES, "Something about cost", DISK_ID, Pillar.COST, rule_id="WAF-COST-003")
        adv_disk = finding(Source.ADVISOR, "Review unattached disks", DISK_ID, Pillar.COST, Severity.LOW)
        idle_ip_id = f"/subscriptions/{SUB}/resourceGroups/rg-app/providers/Microsoft.Network/publicIPAddresses/ip1"
        idle_ip = finding(Source.RULES, "Public IP address is not associated", idle_ip_id, Pillar.COST, Severity.LOW, rule_id="WAF-COST-004")
        outputs = [CollectorOutput([adv, adv_disk]), CollectorOutput([dup, dup.model_copy()]), CollectorOutput([covered_rule, idle_ip])]
        merged = merge_findings(outputs, {idle_ip_id.lower(): 3.65, STORAGE_ID.lower(): 20.0}, "USD")

        self.assertEqual({f.id for f in merged}, {adv.id, adv_disk.id, idle_ip.id})
        self.assertEqual(adv.evidence["also_reported_by"], ["Azure Proactive Resiliency Library g1"])
        self.assertEqual((idle_ip.monthly_cost, idle_ip.monthly_savings, idle_ip.currency), (3.65, 3.65, "USD"))
        self.assertIsNone(adv.monthly_savings)
        self.assertEqual(merged[0].id, adv.id)


class SummaryTests(unittest.TestCase):
    def test_grouping_and_filters(self):
        other = STORAGE_ID.replace("stapp", "stother")
        items = [
            finding(Source.ADVISOR, "Zone redundancy", rule_id="r1", monthly_savings=2.0),
            finding(Source.ADVISOR, "Zone redundancy", other, rule_id="r1", severity=Severity.LOW, monthly_savings=3.0),
            finding(Source.DEFENDER, "Disable public access", pillar=Pillar.SECURITY, severity=Severity.MEDIUM),
        ]
        groups = group_findings(items)
        self.assertEqual(groups[0]["affected_resources"], 2)
        self.assertEqual(groups[0]["severity"], "High")
        self.assertEqual(groups[0]["monthly_savings"], 5.0)
        self.assertEqual(len(filter_findings(items, pillar="security")), 1)
        self.assertEqual(len(filter_findings(items, search="STOTHER")), 1)
        self.assertEqual(len(filter_findings(items, source="advisor", severity="High")), 1)


class FakeArm:
    def __init__(self, fail_cost=False):
        self.fail_cost = fail_cost
        self.queries: list[str] = []

    async def resource_graph(self, query, subscription_ids, **kwargs):
        self.queries.append(query)
        if "resourcecontainers" in query:
            return [{"subscriptionId": SUB.upper(), "name": "Demo"}] if kwargs.get("management_groups") == ["contoso"] else []
        if "summarize count() by subscriptionId" in query:
            return [{"subscriptionId": SUB, "resourceGroup": "rg1", "type": "microsoft.compute/disks", "location": "eastus2", "count_": 1}]
        if "project id = tolower(id), location" in query:
            return [{"id": DISK_ID.lower(), "location": "eastus2"}]
        if "advisorresources" in query:
            return [{"id": f"{DISK_ID}/providers/Microsoft.Advisor/recommendations/x", "subscriptionId": SUB, "category": "HighAvailability",
                     "impact": "High", "problem": "Use zone-redundant disks", "resourceId": DISK_ID, "recommendationTypeId": "t"}]
        if "securityresources" in query:
            raise RuntimeError("Defender unavailable")
        if "diskState" in query:
            return [{"id": DISK_ID, "name": "disk1", "diskSku": "Premium_LRS"}]
        return []

    async def post(self, url, body, api_version=None):
        if self.fail_cost:
            raise RuntimeError("429")
        return {"properties": {"columns": [{"name": "Cost"}, {"name": "ResourceId"}, {"name": "ServiceName"}, {"name": "Currency"}],
                               "rows": [[12.5, DISK_ID, "Storage", "USD"]]}}


class ScanTests(unittest.TestCase):
    def test_scan_survives_collector_failures(self):
        arm = FakeArm()
        with self.assertLogs("waf.scanner", level="ERROR"):
            result = asyncio.run(run_scan([SUB], arm=arm))
        statuses = {s.name: s for s in result.collectors}
        self.assertFalse(statuses["Microsoft Defender for Cloud"].ok)
        self.assertIn("Defender unavailable", statuses["Microsoft Defender for Cloud"].error)
        self.assertTrue(statuses["Azure Advisor"].ok)
        self.assertEqual(result.resource_count, 1)
        unattached = next(f for f in result.findings if f.rule_id == "WAF-COST-003")
        self.assertEqual(unattached.monthly_savings, 12.5)
        self.assertEqual(result.cost.total, 12.5)
        # Only rules whose resource type exists in the inventory run.
        self.assertFalse(any("microsoft.web/serverfarms" in q for q in arm.queries))
        summary = build_summary(result)
        self.assertEqual(summary["findings_by_pillar"]["Cost Optimization"]["total"], 1)
        self.assertEqual(summary["spend_last_30_days"]["amount"], 12.5)

    def test_scan_without_cost(self):
        with self.assertLogs("waf.scanner", level="ERROR"):
            result = asyncio.run(run_scan([SUB], arm=FakeArm(fail_cost=True)))
        self.assertIsNone(result.cost)
        self.assertNotIn("spend_last_30_days", build_summary(result))

    def test_reuses_recent_cost_when_query_fails(self):
        with self.assertLogs("waf.scanner", level="ERROR"):
            previous = asyncio.run(run_scan([SUB], arm=FakeArm()))
        with self.assertLogs("waf.scanner", level="ERROR"):
            result = asyncio.run(run_scan([SUB], arm=FakeArm(fail_cost=True), previous=previous))
        self.assertEqual(result.cost.total, 12.5)
        self.assertEqual(result.resource_costs, previous.resource_costs)
        self.assertIn("Reused cost data", result.collectors[-1].notes)
        previous.completed_at -= timedelta(days=2)
        with self.assertLogs("waf.scanner", level="ERROR"):
            self.assertIsNone(asyncio.run(run_scan([SUB], arm=FakeArm(fail_cost=True), previous=previous)).cost)

    def test_requires_subscriptions(self):
        with self.assertRaises(ValueError):
            asyncio.run(run_scan([], arm=FakeArm()))

    def test_management_groups_resolve_to_subscriptions(self):
        with self.assertLogs("waf.scanner", level="ERROR"):
            result = asyncio.run(run_scan([SUB], arm=FakeArm(), management_group_ids=["contoso"]))
        self.assertEqual(result.subscription_ids, [SUB.lower()])  # the group's subscription isn't scanned twice
        self.assertEqual(result.management_group_ids, ["contoso"])
        self.assertIn("1 subscription(s) from management group(s) contoso", result.collectors[0].notes)
        self.assertEqual(build_summary(result)["management_groups"], ["contoso"])
        with self.assertRaisesRegex(ValueError, "no subscriptions"):
            asyncio.run(run_scan([], arm=FakeArm(), management_group_ids=["empty"]))


if __name__ == "__main__":
    unittest.main()
