import asyncio
import unittest
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from tests.test_prioritize import SUB, finding
from waf import themes
from waf.arm import ArmError
from waf.collectors import CollectorOutput, ScanContext, metrics
from waf.models import Pillar, Severity, Source
from waf.scanner import merge_findings

TARGETS = {t.key: t for t in metrics.TARGETS}
VM = f"/subscriptions/{SUB}/resourceGroups/rg-app/providers/Microsoft.Compute/virtualMachines/vm1"
PG = f"/subscriptions/{SUB}/resourceGroups/rg-app/providers/Microsoft.DBforPostgreSQL/flexibleServers/pg1"
COSMOS = f"/subscriptions/{SUB}/resourceGroups/rg-app/providers/Microsoft.DocumentDB/databaseAccounts/db1"
AKS = f"/subscriptions/{SUB}/resourceGroups/rg-app/providers/Microsoft.ContainerService/managedClusters/aks1"


def series(average=None, maximum=None, minimum=None, total=None, count=14):
    return [{"average": average, "maximum": maximum, "minimum": minimum, "total": total} for _ in range(count)]


def response(**data):
    """Metric name -> points, in the shape of the metrics REST API."""
    return {"value": [{"name": {"value": name}, "timeseries": [{"data": points}]} for name, points in data.items()]}


class FakeMetricsArm:
    """Returns rows for the queried resource type and, per call, only the metrics named in the URL."""

    def __init__(self, rows, data, unsupported=(), error=None):
        self.rows, self.data, self.unsupported, self.error, self.urls = rows, data, unsupported, error, []

    async def resource_graph(self, query, subscription_ids, **_):
        return next((rows for rtype, rows in self.rows.items() if rtype in query), [])

    async def get(self, url, api_version=None):
        self.urls.append(url)
        if self.error:
            raise self.error
        names = parse_qs(urlsplit(url).query)["metricnames"][0].split(",")
        if any(name in self.unsupported for name in names):
            raise ArmError(400, "Failed to find metric configuration")
        return response(**{name: self.data[name] for name in names if name in self.data})


def run(rows, data, unsupported=(), error=None):
    arm = FakeMetricsArm(rows, data, unsupported, error)
    ctx = ScanContext(subscription_ids=[SUB], resource_types={rtype: 1 for rtype in [t.resource_type for t in metrics.TARGETS]})
    return asyncio.run(metrics.collect(arm, ctx)), arm


def run_vm(**data):
    return run({"virtualmachines'": [{"id": VM, "name": "vm1", "size": "Standard_D4s_v5"}]}, data)


IDLE_CPU = series(2.0, 9.0)


class ClassifyTests(unittest.TestCase):
    def verdicts(self, key, **stats):
        utilization = {"average": 0, "peak": 0, "days": 14, **stats.pop("primary", {})}
        return [(v.level, v.severity) for v in metrics.classify(TARGETS[key], {**utilization, **stats})]

    def test_cpu_thresholds(self):
        self.assertEqual(self.verdicts("vm", primary={"average": 3, "peak": 15}), [("low", Severity.MEDIUM)])
        self.assertEqual(self.verdicts("vm", primary={"average": 3, "peak": 40}), [])  # spiky, not idle
        self.assertEqual(self.verdicts("vm", primary={"average": 85, "peak": 99}), [("high", Severity.MEDIUM)])
        self.assertEqual(self.verdicts("vm", primary={"average": 95, "peak": 100}), [("high", Severity.HIGH)])

    def test_every_load_metric_must_be_low(self):
        idle = {"average": 2, "peak": 9}
        self.assertEqual(self.verdicts("vm", primary=idle, memory_used={"average": 30, "peak": 39, "days": 14})[0][0], "low")
        self.assertEqual(self.verdicts("vm", primary=idle, memory_used={"average": 50, "peak": 70, "days": 14}), [])
        # Network is evidence only and never blocks or triggers a verdict.
        self.assertEqual(self.verdicts("vm", primary=idle, network_in_gb_per_day={"average": 900, "peak": 1000})[0][0], "low")

    def test_saturation_blocks_downsizing(self):
        idle = {"average": 2, "peak": 9}
        self.assertEqual(self.verdicts("vm", primary=idle, os_disk_iops_consumed={"average": 92, "peak": 100, "days": 14}),
                         [("high", Severity.HIGH)])
        self.assertEqual(self.verdicts("plan", primary=idle, memory_used={"average": 85, "peak": 95, "days": 14}),
                         [("high", Severity.MEDIUM)])

    def test_storage_nearly_full_unless_auto_grow(self):
        storage = lambda latest: {"average": latest, "peak": latest, "latest": latest, "days": 14}  # noqa: E731
        busy = {"average": 40, "peak": 70}
        self.assertEqual(self.verdicts("sqldb", primary=busy, storage_used=storage(85)), [("storage", Severity.MEDIUM)])
        self.assertEqual(self.verdicts("sqldb", primary=busy, storage_used=storage(95)), [("storage", Severity.HIGH)])
        self.assertEqual(self.verdicts("sqldb", primary=busy, storage_used=storage(75)), [])
        target = TARGETS["pg"]
        self.assertEqual(metrics.classify(target, {"average": 40, "peak": 70, "days": 14, "storage_used": storage(95)}, auto_grow=True), [])

    def test_cosmos_normalized_ru(self):
        self.assertEqual(self.verdicts("cosmos", primary={"average": 2, "peak": 8, "days_peak_over_90": 0}), [("low", Severity.MEDIUM)])
        self.assertEqual(self.verdicts("cosmos", primary={"average": 40, "peak": 100, "days_peak_over_90": 10}), [("high", Severity.MEDIUM)])
        self.assertEqual(self.verdicts("cosmos", primary={"average": 40, "peak": 100, "days_peak_over_90": 5}), [])


class SummarizeTests(unittest.TestCase):
    def test_inverted_memory_network_and_history(self):
        data = response(**{
            "Percentage CPU": IDLE_CPU,
            "Available Memory Percentage": series(average=70.0, minimum=55.0),
            "Network In Total": series(total=2e9),
            "Data Disk IOPS Consumed Percentage": series(average=50.0, maximum=60.0, count=metrics.MIN_DAYS - 1),
        })
        util = metrics.summarize(data, TARGETS["vm"])
        self.assertEqual((util["metric"], util["average"], util["peak"], util["days"]), ("Percentage CPU", 2.0, 9.0, 14))
        self.assertEqual(util["memory_used"], {"average": 30.0, "peak": 45.0, "days": 14})
        self.assertEqual(util["network_in_gb_per_day"], {"average": 2.0, "peak": 2.0})
        self.assertNotIn("data_disk_iops_consumed", util)  # too little history
        self.assertIsNone(metrics.summarize(response(**{"Percentage CPU": series(1, 2, count=metrics.MIN_DAYS - 1)}), TARGETS["vm"]))

    def test_half_day_points_count_as_days(self):
        data = response(node_cpu_usage_percentage=series(3.0, 10.0, count=28))
        self.assertEqual(metrics.summarize(data, TARGETS["aks"])["days"], 14)


class CollectTests(unittest.TestCase):
    def test_one_call_per_resource_with_every_metric(self):
        output, arm = run_vm(**{"Percentage CPU": IDLE_CPU, "Available Memory Percentage": series(average=80.0, minimum=70.0)})
        [url] = arm.urls
        self.assertIn("metricnames=Percentage%20CPU,Available%20Memory%20Percentage,OS%20Disk", url)
        self.assertIn("aggregation=Average,Maximum,Minimum,Total", url)
        [found] = output.findings
        self.assertEqual((found.pillar, found.source, found.rule_id), (Pillar.COST, Source.METRICS, "WAF-UTIL-VM-LOW"))
        self.assertEqual(found.title, "Virtual machine is underutilized")
        self.assertEqual(found.evidence["utilization"]["average"], 2.0)
        self.assertEqual(found.evidence["utilization"]["memory_used"]["peak"], 30.0)
        self.assertEqual(found.evidence["savings_ratio"], 0.5)

    def test_unsupported_optional_metric_keeps_cpu(self):
        rows = {"virtualmachines'": [{"id": VM, "name": "vm1"}]}
        output, arm = run(rows, {"Percentage CPU": series(85.0, 99.0)}, unsupported=("Available Memory Percentage",))
        self.assertEqual(len(arm.urls), 2)
        self.assertNotIn("Available", arm.urls[1])
        [found] = output.findings
        self.assertEqual((found.pillar, found.severity, found.rule_id), (Pillar.PERFORMANCE, Severity.MEDIUM, "WAF-UTIL-VM-HIGH"))
        self.assertIn("only the primary metric", output.notes)

    def test_disk_saturation_recommends_disk_changes(self):
        output, _ = run_vm(**{"Percentage CPU": IDLE_CPU, "OS Disk IOPS Consumed Percentage": series(85.0, 100.0)})
        [found] = output.findings
        self.assertEqual(found.pillar, Pillar.PERFORMANCE)
        self.assertIn("OS disk IOPS consumed average 85.0%", found.description)
        self.assertIn("Premium SSD v2", found.recommendation)

    def test_postgres_storage_and_cosmos_findings(self):
        rows = {
            "dbforpostgresql": [{"id": PG, "name": "pg1", "auto_grow": "Disabled"}],
            "documentdb": [{"id": COSMOS, "name": "db1"}],
        }
        data = {
            "cpu_percent": series(30.0, 60.0),
            "memory_percent": series(50.0, 60.0),
            "storage_percent": series(91.0, 92.5),
            "NormalizedRUConsumption": series(1.0, 6.0),
        }
        output, _ = run(rows, data)
        by_rule = {f.rule_id: f for f in output.findings}
        self.assertEqual(set(by_rule), {"WAF-UTIL-PG-STORAGE", "WAF-UTIL-COSMOS-LOW"})
        storage = by_rule["WAF-UTIL-PG-STORAGE"]
        self.assertEqual((storage.pillar, storage.severity), (Pillar.RELIABILITY, Severity.HIGH))
        self.assertEqual(storage.evidence["utilization"]["storage_used"]["latest"], 92.5)
        cosmos = by_rule["WAF-UTIL-COSMOS-LOW"]
        self.assertNotIn("savings_ratio", cosmos.evidence)
        self.assertIn("throughput setting", cosmos.evidence["savings_basis"])

    def test_aks_uses_half_day_grain(self):
        rows = {"managedclusters": [{"id": AKS, "name": "aks1", "instances": 3}]}
        output, arm = run(rows, {"node_cpu_usage_percentage": series(2.0, 8.0, count=28)})
        self.assertIn("interval=PT12H", arm.urls[0])
        self.assertEqual(output.findings[0].rule_id, "WAF-UTIL-AKS-LOW")

    def test_resource_limit_is_shared_across_types(self):
        rows = {
            "virtualmachines'": [{"id": f"{VM}{i}", "name": f"vm{i}"} for i in range(5)],
            "documentdb": [{"id": f"{COSMOS}{i}", "name": f"db{i}"} for i in range(5)],
        }
        with mock.patch.object(metrics, "MAX_RESOURCES", 4):
            output, arm = run(rows, {})
        self.assertEqual(sum("virtualMachines" in u for u in arm.urls), 2)
        self.assertEqual(sum("databaseAccounts" in u for u in arm.urls), 2)
        self.assertIn("Skipped 6", output.notes)

    def test_all_failures_fail_the_collector(self):
        with self.assertRaises(RuntimeError):
            run({"virtualmachines'": [{"id": VM, "name": "vm1"}]}, {}, error=ArmError(403, "denied"))

    def test_merges_into_advisor_and_estimates_savings(self):
        util = run_vm(**{"Percentage CPU": IDLE_CPU})[0].findings[0]
        advisor = finding("Right-size or shutdown underutilized virtual machines", VM, pillar=Pillar.COST)
        merged = merge_findings([CollectorOutput([advisor]), CollectorOutput([util])], {VM.lower(): 200.0}, "USD")
        self.assertEqual([f.source for f in merged], [Source.ADVISOR])
        self.assertEqual(merged[0].evidence["utilization"]["peak"], 9.0)
        alone = merge_findings([CollectorOutput([util])], {VM.lower(): 200.0}, "USD")
        self.assertEqual(alone[0].monthly_savings, 100.0)

    def test_storage_warning_isnt_absorbed_by_other_reliability_findings(self):
        db = f"/subscriptions/{SUB}/resourceGroups/rg-app/providers/Microsoft.Sql/servers/s1/databases/db1"
        storage = finding("Azure SQL database storage is nearly full", db, source=Source.METRICS, rule_id="WAF-UTIL-SQLDB-STORAGE")
        advisor = finding("Enable zone redundancy for the database", db)
        merged = merge_findings([CollectorOutput([advisor]), CollectorOutput([storage])], {}, None)
        self.assertEqual(sorted(f.source.value for f in merged), [Source.ADVISOR.value, Source.METRICS.value])

    def test_titles_map_to_the_scalability_theme(self):
        for target in metrics.TARGETS:
            titles = [f"{target.label} is underutilized", f"{target.label} is overutilized"]
            titles += [target.storage_title] if target.storage_title else []
            for title in titles:
                self.assertEqual(themes.theme_for(finding(title, VM)).id, "scalability", title)


if __name__ == "__main__":
    unittest.main()
