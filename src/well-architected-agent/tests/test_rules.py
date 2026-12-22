import asyncio
import unittest

from waf import themes
from waf.collectors import ScanContext, rules
from waf.models import Pillar, Severity, Source

SUB = "00000000-0000-0000-0000-000000000001"
RG = f"/subscriptions/{SUB}/resourceGroups/rg-app/providers"
PLAN = f"{RG}/Microsoft.Web/serverFarms/plan1"
AKS = f"{RG}/Microsoft.ContainerService/managedClusters/aks1"
VM = f"{RG}/Microsoft.Compute/virtualMachines/vm1"


class FakeGraphArm:
    """Returns the rows of the first rule whose query contains a marker; records every query."""

    def __init__(self, rows_by_marker):
        self.rows_by_marker, self.queries = rows_by_marker, []

    async def resource_graph(self, query, subscription_ids, **_):
        self.queries.append(query)
        return next((rows for marker, rows in self.rows_by_marker.items() if marker in query), [])


def run(resource_types, rows_by_marker):
    arm = FakeGraphArm(rows_by_marker)
    ctx = ScanContext(subscription_ids=[SUB], resource_types={t: 1 for t in resource_types})
    return asyncio.run(rules.collect(arm, ctx)), arm


class PerformanceRuleTests(unittest.TestCase):
    def test_rules_run_only_for_inventoried_types(self):
        output, arm = run(["microsoft.containerservice/managedclusters", "microsoft.network/networkinterfaces"], {})
        self.assertEqual(len(arm.queries), 2)
        self.assertIn("Ran 2/2 custom rules (WAF-PERF-004, WAF-PERF-005).", output.notes)

    def test_rows_become_performance_findings(self):
        rows = {
            "elasticScaleEnabled": [{"id": PLAN, "name": "plan1", "skuName": "P1v3", "skuTier": "PremiumV3", "instances": 1}],
            "enableAutoScaling": [{"id": AKS, "name": "aks1", "poolsWithoutAutoscaler": ["system", "user1"], "nodes": 5}],
            "enableAcceleratedNetworking": [{"id": VM, "name": "vm1", "vmSize": "Standard_D4s_v5", "nics": ["vm1-nic"]}],
        }
        types = ["microsoft.web/serverfarms", "microsoft.containerservice/managedclusters", "microsoft.network/networkinterfaces"]
        output, _ = run(types, rows)
        by_rule = {f.rule_id: f for f in output.findings}
        self.assertEqual(set(by_rule), {"WAF-PERF-002", "WAF-PERF-004", "WAF-PERF-005"})
        self.assertTrue(all(f.pillar == Pillar.PERFORMANCE and f.source == Source.RULES for f in output.findings))
        self.assertEqual(by_rule["WAF-PERF-002"].evidence["instances"], 1)
        self.assertEqual(by_rule["WAF-PERF-004"].evidence["poolsWithoutAutoscaler"], ["system", "user1"])
        # Accelerated networking is reported on the VM, naming its network interfaces.
        nic = by_rule["WAF-PERF-005"]
        self.assertEqual((nic.resource_id, nic.resource_type, nic.severity), (VM, "Microsoft.Compute/virtualMachines", Severity.LOW))
        self.assertEqual(nic.evidence["nics"], ["vm1-nic"])

    def test_titles_map_to_themes(self):
        expected = {"WAF-PERF-002": "scalability", "WAF-PERF-003": "scalability", "WAF-PERF-004": "scalability",
                    "WAF-PERF-005": "scalability", "WAF-PERF-006": "scalability", "WAF-PERF-007": "lifecycle"}
        for rule_id, theme in expected.items():
            rule = rules.RULES_BY_ID[rule_id]
            finding = rules.to_finding(rule, {"id": VM, "name": "vm1"})
            self.assertEqual(themes.theme_for(finding).id, theme, rule.title)


if __name__ == "__main__":
    unittest.main()
