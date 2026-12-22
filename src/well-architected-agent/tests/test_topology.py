import asyncio
import json
import unittest
from datetime import datetime, timezone

from waf.applications import AppIndex
from waf.collectors import topology as collector
from waf.models import Finding, Pillar, ScanResult, Severity, Source
from waf.profile import Application, Profile
from waf.themes import theme_for
from waf.topology import (
    MAX_EDGES, RULE_CROSS_REGION, RULE_FAILING, RULE_SHARED, RULE_SLOW, RULE_SPOF, Graph, analyze, application_subgraph,
    from_stored, link_related, single_point_reason, to_stored, topology_view,
)

SUB = "00000000-0000-0000-0000-000000000001"


def rid(group, provider, name):
    return f"/subscriptions/{SUB}/resourcegroups/{group}/providers/{provider}/{name}"


PLAN = rid("rg-web", "microsoft.web/serverfarms", "plan")
APP1, APP2, APP3 = (rid("rg-web", "microsoft.web/sites", n) for n in ("app1", "app2", "app3"))
SQL = rid("rg-data", "microsoft.sql/servers", "sql1")
DB = f"{SQL}/databases/orders"
VAULT = rid("rg-shared", "microsoft.keyvault/vaults", "kv1")
STORAGE = rid("rg-data", "microsoft.storage/storageaccounts", "st1")
VNET = rid("rg-net", "microsoft.network/virtualnetworks", "vnet1")
SUBNET = f"{VNET}/subnets/apps"
COMPONENT = rid("rg-web", "microsoft.insights/components", "appi")
WORKSPACE = rid("rg-web", "microsoft.operationalinsights/workspaces", "logs")


def node(graph, resource_id, location="eastus2", **props):
    n = graph.node(resource_id, location=location)
    n.props = props
    return n


def graph_with(edges, props=None, locations=None):
    graph = Graph()
    for source, target, kind, *evidence in edges:
        graph.add_edge(source, target, kind, evidence[0] if evidence else None)
    for resource_id, values in (props or {}).items():
        graph.nodes[resource_id].props = values
    for n in graph.nodes.values():
        n.location = (locations or {}).get(n.id, "eastus2")
    return graph


def by_rule(findings):
    result = {}
    for f in findings:
        result.setdefault(f.rule_id, []).append(f)
    return result


class EdgeFamilyTests(unittest.TestCase):
    def test_configured_edge_families(self):
        graph = Graph()
        collector.add_web(graph, [{"id": APP1, "plan": PLAN, "subnet": SUBNET}])
        collector.add_private_endpoints(graph, [{"id": rid("rg-data", "microsoft.network/privateendpoints", "pe"), "subnet": SUBNET,
                                                 "connections": [{"properties": {"privateLinkServiceId": STORAGE.upper()}}]}])
        vm, nic, disk = rid("rg-vm", "microsoft.compute/virtualmachines", "vm1"), rid("rg-vm", "microsoft.network/networkinterfaces", "nic1"), rid("rg-vm", "microsoft.compute/disks", "os")
        pip, nsg = rid("rg-vm", "microsoft.network/publicipaddresses", "pip1"), rid("rg-vm", "microsoft.network/networksecuritygroups", "nsg1")
        ips: dict[str, str] = {}
        nic_vm = collector.add_nics(graph, [{"id": nic, "vm": vm, "nsg": nsg, "ipConfigurations": [
            {"properties": {"subnet": {"id": SUBNET}, "publicIPAddress": {"id": pip}, "privateIPAddress": "10.0.0.4"}}]}], ips)
        collector.add_vms(graph, [{"id": vm, "osDisk": disk, "dataDisks": [{"managedDisk": {"id": disk + "-data"}}]}])
        peer = rid("rg-net", "microsoft.network/virtualnetworks", "hub")
        collector.add_vnets(graph, [{"id": VNET, "location": "eastus2", "subnets": [{"id": SUBNET, "properties": {"networkSecurityGroup": {"id": nsg}}}],
                                     "peerings": [{"properties": {"remoteVirtualNetwork": {"id": peer}}}]}])
        env, aca, aks = rid("rg-aca", "microsoft.app/managedenvironments", "env"), rid("rg-aca", "microsoft.app/containerapps", "api"), rid("rg-aks", "microsoft.containerservice/managedclusters", "aks")
        collector.add_containers(graph, [{"id": aca, "type": "microsoft.app/containerapps", "environment": env},
                                         {"id": env, "type": "microsoft.app/managedenvironments", "infrastructureSubnet": SUBNET},
                                         {"id": aks, "type": "microsoft.containerservice/managedclusters", "pools": [{"vnetSubnetID": SUBNET}]}])
        pool = rid("rg-data", "microsoft.sql/servers", "sql1") + "/elasticpools/pool"
        collector.add_sql(graph, [{"id": DB, "elasticPool": pool}])
        collector.add_monitoring(graph, [{"id": COMPONENT, "workspace": WORKSPACE}])
        kinds = {(e.source, e.target): e.kind for e in graph.edges.values()}
        expected = {
            (APP1, PLAN): "hosted-on", (APP1, SUBNET): "vnet-integration",
            (rid("rg-data", "microsoft.network/privateendpoints", "pe"), STORAGE): "private-link",
            (vm, nic): "network-interface", (nic, SUBNET): "in-subnet", (nic, pip): "public-ip", (nic, nsg): "nsg",
            (vm, disk): "disk", (vm, disk + "-data"): "disk", (SUBNET, VNET): "part-of", (SUBNET, nsg): "nsg", (VNET, peer): "peered-with",
            (aca, env): "hosted-on", (env, SUBNET): "in-subnet", (aks, SUBNET): "in-subnet",
            (DB, SQL): "hosted-on", (DB, pool): "hosted-on", (COMPONENT, WORKSPACE): "telemetry",
        }
        for pair, kind in expected.items():
            self.assertEqual(kinds.get(pair), kind, pair)
        self.assertEqual((nic_vm, ips), ({nic: vm}, {"10.0.0.4": vm}))
        self.assertEqual(graph.nodes[SUBNET].type, "microsoft.network/virtualnetworks/subnets")

    def test_ingress_backends_resolve_to_resources(self):
        graph = Graph()
        site = node(graph, APP1, hostNames=["app1.azurewebsites.net"])
        vm, nic = rid("rg-vm", "microsoft.compute/virtualmachines", "vm1"), rid("rg-vm", "microsoft.network/networkinterfaces", "nic1")
        gateway = rid("rg-edge", "microsoft.network/applicationgateways", "agw")
        resolver = collector.Resolver(graph.nodes, {"10.0.0.4": vm})
        collector.add_ingress(graph, [{"id": gateway, "type": "microsoft.network/applicationgateways", "pools": [{"properties": {
            "backendAddresses": [{"fqdn": "APP1.azurewebsites.net"}, {"ipAddress": "10.0.0.4"}, {"fqdn": "api.partner.example"}],
            "backendIPConfigurations": [{"id": f"{nic}/ipConfigurations/ipconfig1"}]}}]}], resolver, {nic: vm})
        targets = {e.target for e in graph.edges.values() if e.source == gateway and e.kind == "routes-to"}
        self.assertEqual(targets, {site.id, vm, "external:api.partner.example"})
        frontdoor = rid("rg-edge", "microsoft.network/frontdoors", "fd")
        collector.add_ingress(graph, [{"id": frontdoor, "type": "microsoft.network/frontdoors",
                                       "backendPools": [{"properties": {"backends": [{"address": "app1.azurewebsites.net"}]}}]}], resolver, {})
        self.assertIn((frontdoor, site.id, "routes-to"), graph.edges)

    def test_managed_identity_role_assignments(self):
        uai = rid("rg-id", "microsoft.managedidentity/userassignedidentities", "id-api")
        graph = Graph()
        collector.add_identity(
            graph,
            identities=[{"id": APP1, "principalId": "p-app1"}, {"id": APP2, "assigned": [uai.upper()]}],
            user_identities=[{"id": uai, "principalId": "p-uai"}],
            assignments=[
                {"principalId": "p-app1", "scope": VAULT, "role": "4633458b-17de-408a-b874-0445c86b69e6"},
                {"principalId": "p-uai", "scope": f"{STORAGE}/blobservices/default/containers/c", "role": "custom-role"},
                {"principalId": "p-app1", "scope": APP1, "role": "x"},  # self-assignment
                {"principalId": "someone-else", "scope": VAULT, "role": "x"},
            ],
            role_names={"custom-role": "Blob Writer"},
        )
        edges = {(e.source, e.target): e.evidence for e in graph.edges.values()}
        self.assertEqual(set(edges), {(APP1, VAULT), (APP2, STORAGE)})
        self.assertEqual(edges[(APP1, VAULT)]["role"], "Key Vault Secrets User")
        self.assertEqual(edges[(APP2, STORAGE)]["via"], "user-assigned identity id-api")
        self.assertEqual(edges[(APP2, STORAGE)]["role"], "Blob Writer")


class ObservedTests(unittest.TestCase):
    def setUp(self):
        self.graph = Graph()
        node(self.graph, APP1)
        node(self.graph, DB)
        self.graph.nodes[DB].name = "orders"
        node(self.graph, SQL)
        node(self.graph, rid("rg-data", "microsoft.cache/redis", "cache1"))
        node(self.graph, STORAGE)
        node(self.graph, rid("rg-ai", "microsoft.cognitiveservices/accounts", "aoai"), customSubDomain="my-openai")
        node(self.graph, COMPONENT)
        self.resolver = collector.Resolver(self.graph.nodes, {})

    def test_target_hosts(self):
        self.assertEqual(collector.target_host("sql1.database.windows.net | orders"), "sql1.database.windows.net")
        self.assertEqual(collector.target_host("https://St1.blob.core.windows.net:443/container"), "st1.blob.core.windows.net")
        self.assertEqual(collector.target_host("cache1.redis.cache.windows.net:6380"), "cache1.redis.cache.windows.net")
        self.assertEqual(collector.target_host("chat gpt-4o"), "")
        self.assertEqual(collector.target_host("unknown"), "")

    def test_rows_map_by_hostname_and_role(self):
        rows = [
            {"role": "app1", "target": "sql1.database.windows.net | orders", "dependency_type": "SQL", "calls": 500, "failures": 50, "p95_ms": 40},
            {"role": "app1", "target": "sql1.database.windows.net | orders", "dependency_type": "SQL", "calls": 100, "failures": 0, "p95_ms": 90},
            {"role": "app1", "target": "sql1.database.windows.net | other", "dependency_type": "SQL", "calls": 5, "failures": 0, "p95_ms": 9},
            {"role": "app1", "target": "cache1.redis.cache.windows.net:6380", "dependency_type": "Redis", "calls": 10, "failures": 0, "p95_ms": 2},
            {"role": "app1", "target": "st1.queue.core.windows.net", "dependency_type": "Azure queue", "calls": 10, "failures": 0, "p95_ms": 2},
            {"role": "app1", "target": "my-openai.openai.azure.com", "dependency_type": "HTTP", "calls": 10, "failures": 0, "p95_ms": 2},
            {"role": "worker", "target": "api.stripe.com", "dependency_type": "HTTP", "calls": 10, "failures": 1, "p95_ms": 2},
            {"role": "worker", "target": "10.1.2.3:443", "dependency_type": "HTTP", "calls": 10, "failures": 1, "p95_ms": 2},
        ]
        mapped = collector.add_observed(self.graph, self.resolver, COMPONENT, rows, [5])
        edges = {(e.source, e.target): e.evidence for e in self.graph.edges.values()}
        self.assertEqual(mapped, 6)
        orders = edges[(APP1, DB)]
        self.assertEqual((orders["calls"], orders["failures"], orders["failure_rate"], orders["p95_ms"]), (600, 50, 0.0833, 90))
        self.assertIn((APP1, SQL), edges)  # unknown database falls back to the server
        self.assertIn((APP1, rid("rg-data", "microsoft.cache/redis", "cache1")), edges)
        self.assertIn((APP1, STORAGE), edges)
        self.assertIn((APP1, rid("rg-ai", "microsoft.cognitiveservices/accounts", "aoai")), edges)
        # An unknown role stays on the component; unknown hosts become external nodes; IPs without a NIC are dropped.
        self.assertIn((COMPONENT, "external:api.stripe.com"), edges)
        self.assertEqual(self.graph.nodes["external:api.stripe.com"].tier, "external")

    def test_query_response_shapes(self):
        arm_proxy = {"Tables": [{"Columns": [{"ColumnName": "target"}, {"ColumnName": "calls"}], "Rows": [["a", 1]]}]}
        api = {"tables": [{"columns": [{"name": "target"}, {"name": "calls"}], "rows": [["b", 2]]}]}
        self.assertEqual(collector._rows(arm_proxy), [{"target": "a", "calls": 1}])
        self.assertEqual(collector._rows(api), [{"target": "b", "calls": 2}])
        self.assertEqual(collector._rows({}), [])

    def test_observed_collection_tolerates_missing_access(self):
        from waf.arm import ArmError

        class Arm:
            def __init__(self):
                self.urls = []

            async def post(self, url, body, api_version=None):
                self.urls.append((url, api_version))
                if "denied" in url:
                    raise ArmError(403, "AuthorizationFailed")
                return {"Tables": [{"Columns": [{"ColumnName": c} for c in ("component", "role", "target", "dependency_type", "calls", "failures", "p95_ms")],
                                    "Rows": [[COMPONENT, "app1", "st1.blob.core.windows.net", "Azure blob", 10, 0, 5]]}]}

        arm = Arm()
        components = [{"id": COMPONENT, "workspace": WORKSPACE}, {"id": COMPONENT + "2", "workspace": WORKSPACE},
                      {"id": rid("rg", "microsoft.insights/components", "x"), "workspace": rid("rg", "microsoft.operationalinsights/workspaces", "denied")}]
        note = asyncio.run(collector.collect_observed(arm, self.graph, self.resolver, components))
        self.assertIn("couldn't query 1: denied: no access", note)
        self.assertEqual(len(arm.urls), 2)  # one query per workspace
        self.assertEqual(arm.urls[0], (f"{WORKSPACE}/api/query", "2020-08-01"))
        self.assertIn((APP1, STORAGE, "observed-call"), self.graph.edges)
        self.assertEqual(asyncio.run(collector.collect_observed(arm, Graph(), self.resolver, [])), "no Application Insights components")


class RedundancyTests(unittest.TestCase):
    def reason(self, resource_id, **props):
        graph = Graph()
        return single_point_reason(node(graph, resource_id, **props))

    def test_single_points(self):
        self.assertEqual(self.reason(PLAN, skuTier="PremiumV3", capacity=1), "runs on a single instance")
        self.assertEqual(self.reason(PLAN, skuTier="PremiumV3", capacity=3), "isn't zone-redundant")
        self.assertIsNone(self.reason(PLAN, skuTier="PremiumV3", capacity=3, zoneRedundant=True))
        self.assertIsNone(self.reason(PLAN, skuTier="FlexConsumption", capacity=0))
        vm = rid("rg", "microsoft.compute/virtualmachines", "vm")
        self.assertIn("standalone", self.reason(vm, kind="x"))
        self.assertIsNone(self.reason(vm, availabilitySet="/x"))
        redis = rid("rg", "microsoft.cache/redis", "c")
        self.assertIn("Basic", self.reason(redis, skuName="Basic"))
        self.assertIsNone(self.reason(redis, skuName="Premium", zones=["1", "2"]))
        self.assertIn("LRS", self.reason(STORAGE, skuName="Standard_LRS"))
        self.assertIsNone(self.reason(STORAGE, skuName="Standard_ZRS"))
        self.assertIsNone(self.reason(DB, zoneRedundant=True))
        cosmos = rid("rg", "microsoft.documentdb/databaseaccounts", "c")
        self.assertIsNotNone(self.reason(cosmos, regions=1))
        self.assertIsNone(self.reason(cosmos, regions=2))
        self.assertIsNotNone(self.reason(rid("rg", "microsoft.network/applicationgateways", "g"), appGwCapacity=1))
        self.assertIsNone(self.reason(rid("rg", "microsoft.network/applicationgateways", "g"), minCapacity=2))
        self.assertIsNone(self.reason(VAULT, skuName="standard"))  # not evaluated
        self.assertIsNone(self.reason(PLAN))  # no properties, not evaluated


class AnalysisTests(unittest.TestCase):
    def test_shared_single_point_of_failure(self):
        gateway = rid("rg-edge", "microsoft.network/applicationgateways", "agw")
        graph = graph_with([(APP1, PLAN, "hosted-on"), (APP2, PLAN, "hosted-on"), (APP3, PLAN, "hosted-on"), (gateway, APP1, "routes-to")],
                           {PLAN: {"skuTier": "PremiumV3", "capacity": 1}, gateway: {"appGwCapacity": 2}})
        spof = by_rule(analyze(graph))[RULE_SPOF][0]
        self.assertEqual((spof.resource_id, spof.severity, spof.source, spof.pillar), (PLAN, Severity.HIGH, Source.TOPOLOGY, Pillar.RELIABILITY))
        self.assertEqual(spof.evidence["dependent_count"], 4)  # three apps and the gateway in front of one
        self.assertIn("agw → app1 → plan", spof.evidence["paths"])
        self.assertIn("single instance", spof.description)
        self.assertEqual(theme_for(spof).id, "dependencies")

    def test_single_point_needs_a_shared_dependent_chain(self):
        graph = graph_with([(APP1, PLAN, "hosted-on"), (APP1, SUBNET, "vnet-integration"), (APP2, SUBNET, "vnet-integration")],
                           {PLAN: {"skuTier": "PremiumV3", "capacity": 1}})
        self.assertEqual(analyze(graph), [])  # one app on the plan; Advisor and APRL already cover it
        redundant = graph_with([(APP1, PLAN, "hosted-on"), (APP2, PLAN, "hosted-on")], {PLAN: {"skuTier": "PremiumV3", "capacity": 3, "zoneRedundant": True}})
        self.assertEqual(analyze(redundant), [])

    def test_single_instance_gateway_routes_to_several_backends(self):
        gateway = rid("rg-edge", "microsoft.network/applicationgateways", "agw")
        graph = graph_with([(gateway, APP1, "routes-to"), (gateway, APP2, "routes-to")], {gateway: {"appGwCapacity": 1}})
        self.assertEqual([f.rule_id for f in analyze(graph)], [RULE_SPOF])

    def test_shared_dependency(self):
        graph = graph_with([(APP1, VAULT, "rbac-access"), (APP2, VAULT, "rbac-access"), (APP3, VAULT, "rbac-access"),
                            (COMPONENT, VAULT, "rbac-access")])
        shared = by_rule(analyze(graph))[RULE_SHARED][0]
        self.assertEqual((shared.resource_id, shared.evidence["dependent_count"], shared.severity), (VAULT, 3, Severity.LOW))
        # Two workloads in different resource groups also count; two in the same group don't.
        other = rid("rg-other", "microsoft.web/sites", "x")
        self.assertIn(RULE_SHARED, by_rule(analyze(graph_with([(APP1, VAULT, "rbac-access"), (other, VAULT, "rbac-access")]))))
        self.assertEqual(analyze(graph_with([(APP1, VAULT, "rbac-access"), (APP2, VAULT, "rbac-access")])), [])
        # Transitive callers don't inflate the blast radius.
        chain = graph_with([(APP1, VAULT, "rbac-access"), (APP2, APP1, "observed-call", {"calls": 1}), (APP3, APP2, "observed-call", {"calls": 1})])
        self.assertNotIn(RULE_SHARED, by_rule(analyze(chain)))

    def test_monitoring_access_is_not_a_runtime_dependency(self):
        env = rid("rg-aca", "microsoft.app/managedenvironments", "env")
        aca = rid("rg-aca", "microsoft.app/containerapps", "api")
        project = rid("rg-ai", "microsoft.cognitiveservices/accounts", "ai")
        graph = graph_with([(aca, env, "hosted-on"), (COMPONENT, aca, "observed-call", {"calls": 5}), (project, COMPONENT, "rbac-access")],
                           {env: {"zoneRedundant": False}})
        spof = by_rule(analyze(graph))[RULE_SPOF][0]
        self.assertEqual(sorted(spof.evidence["dependents"]), ["api", "appi"])

    def test_cross_region_dependency(self):
        graph = graph_with([(APP1, DB, "observed-call", {"calls": 10}), (APP2, DB, "rbac-access"), (APP3, VAULT, "rbac-access")],
                           locations={APP1: "eastus2", APP2: "westus3", DB: "westus3", APP3: "eastus2", VAULT: "global"})
        cross = by_rule(analyze(graph))[RULE_CROSS_REGION]
        self.assertEqual([f.resource_id for f in cross], [APP1])
        self.assertEqual(cross[0].evidence["dependencies"][0]["dependency_region"], "westus3")
        self.assertEqual(cross[0].pillar, Pillar.PERFORMANCE)

    def test_failing_and_slow_calls(self):
        external = "external:api.partner.example"
        graph = graph_with([
            (APP1, DB, "observed-call", {"calls": 1000, "failures": 300, "failure_rate": 0.3, "p95_ms": 2500}),
            (APP2, DB, "observed-call", {"calls": 99, "failures": 99, "failure_rate": 1.0, "p95_ms": 9000}),  # too few calls
            (APP2, STORAGE, "observed-call", {"calls": 500, "failures": 10, "failure_rate": 0.02, "p95_ms": 200}),
            (APP3, external, "observed-call", {"calls": 200, "failures": 20, "failure_rate": 0.1, "p95_ms": 2000}),
        ])
        graph.nodes[external].type, graph.nodes[external].tier, graph.nodes[external].in_scope = "external", "external", False
        rules = by_rule(analyze(graph))
        failing = {f.resource_id: f for f in rules[RULE_FAILING]}
        self.assertEqual(set(failing), {DB, APP3})  # external dependency reported on the caller
        self.assertEqual(failing[DB].severity, Severity.HIGH)
        self.assertEqual(failing[APP3].severity, Severity.MEDIUM)
        self.assertEqual([f.resource_id for f in rules[RULE_SLOW]], [DB])  # 2000 ms to an external API is under its threshold


class StorageAndViewTests(unittest.TestCase):
    def graph(self):
        graph = graph_with([(APP1, PLAN, "hosted-on"), (APP2, PLAN, "hosted-on"), (APP1, DB, "observed-call", {"calls": 10}),
                            (APP1, SUBNET, "vnet-integration"), (SUBNET, VNET, "part-of")],
                           {PLAN: {"skuTier": "PremiumV3", "capacity": 1}})
        return graph

    def scan(self, topology=None, findings=None):
        now = datetime.now(timezone.utc)
        return ScanResult(scan_id="scan-1", started_at=now, completed_at=now, subscription_ids=[SUB],
                          topology=topology or {}, findings=findings or [])

    def test_round_trip_and_caps(self):
        graph = self.graph()
        stored = to_stored(graph)
        self.assertEqual(stored["nodes"][[n["id"] for n in stored["nodes"]].index(PLAN)]["redundancy"], "runs on a single instance")
        restored = from_stored(json.loads(json.dumps(stored)))
        self.assertEqual(set(restored.edges), set(graph.edges))
        self.assertEqual(single_point_reason(restored.nodes[PLAN]), "runs on a single instance")
        big = Graph()
        for i in range(MAX_EDGES + 10):
            big.add_edge(f"{APP1}-{i}", PLAN, "hosted-on")
        stored = to_stored(big)
        self.assertLessEqual(len(stored["edges"]), MAX_EDGES)
        self.assertGreaterEqual(stored["truncated"]["edges"], 10)

    def test_scan_result_backward_compatible(self):
        old = self.scan().model_dump(mode="json")
        old.pop("topology")
        loaded = ScanResult.model_validate(old)
        self.assertEqual(loaded.topology, {})
        view = topology_view(loaded, Profile())
        self.assertFalse(view["available"])
        self.assertEqual(ScanResult.model_validate_json(self.scan(to_stored(self.graph())).model_dump_json()).topology["nodes"][0]["id"], APP1)

    def test_application_subgraph(self):
        graph = self.graph()
        app = Application(name="Web", resource_groups=["rg-web"])
        sub = application_subgraph(graph, AppIndex([app], {}), "web")
        # The app's resources plus one hop: the database and subnet, but not the VNet two hops away.
        self.assertEqual(set(sub.nodes), {APP1, APP2, PLAN, DB, SUBNET})
        self.assertNotIn((SUBNET, VNET, "part-of"), sub.edges)

    def test_view_lists_issues_and_link_related(self):
        graph = self.graph()
        topology_findings = analyze(graph)
        advisor = Finding(id="F-advisor", pillar=Pillar.RELIABILITY, severity=Severity.HIGH, source=Source.ADVISOR, title="Zone redundancy",
                          resource_id=PLAN.upper())
        findings = [*topology_findings, advisor]
        link_related(findings)
        self.assertEqual(topology_findings[0].evidence["related_findings"], ["F-advisor"])
        profile = Profile(applications=[Application(name="Web", resource_groups=["rg-web"])])
        scan = self.scan(to_stored(graph), findings)
        view = topology_view(scan, profile)
        self.assertEqual(view["counts"]["nodes"], 6)
        self.assertEqual(view["issues"]["single_points_of_failure"][0]["finding_id"], topology_findings[0].id)
        plan = next(n for n in view["nodes"] if n["id"] == PLAN)
        self.assertEqual((plan["tier"], plan["applications"], plan["finding_count"]), ("compute", ["Web"], 2))
        compact = topology_view(scan, profile, "web", include_network=False, detail=False)
        self.assertEqual(compact["application"], "Web")
        self.assertNotIn("network", compact["tiers"])
        self.assertTrue(any("app1 → plan (hosted-on)" == e for e in compact["edges"]))
        with self.assertRaises(KeyError):
            topology_view(scan, profile, "missing")


class CollectTests(unittest.TestCase):
    def test_collect_builds_scoped_graph_and_survives_failures(self):
        other_sub = APP3.replace(SUB, "99999999-9999-9999-9999-999999999999")

        class Arm:
            async def resource_graph(self, query, subscription_ids, **_):
                if "virtualNetworkSubnetId" in query:
                    return [{"id": APP1, "plan": PLAN, "subnet": ""}, {"id": APP2, "plan": PLAN, "subnet": ""}, {"id": other_sub, "plan": other_sub + "-plan"}]
                if "skuTier" in query:
                    return [{"id": PLAN, "name": "plan", "type": "microsoft.web/serverfarms", "location": "eastus2", "skuTier": "PremiumV3", "capacity": 1},
                            {"id": APP1, "name": "app1", "type": "microsoft.web/sites", "location": "eastus2"},
                            {"id": APP2, "name": "app2", "type": "microsoft.web/sites", "location": "westus3"}]
                if "authorizationresources" in query:
                    raise RuntimeError("throttled")
                return []

        locations = {APP1: "eastus2", APP2: "westus3", PLAN: "eastus2"}
        with self.assertLogs("waf.collectors.topology", level="WARNING"):
            output = asyncio.run(collector.collect(Arm(), [SUB], locations))
            scoped = asyncio.run(collector.collect(Arm(), [SUB], locations, {"eastus2"}))
        self.assertEqual({e["kind"] for e in output.stored["edges"]}, {"hosted-on"})
        self.assertEqual(len(output.stored["edges"]), 2)  # the other subscription's app and plan are out of scope
        self.assertEqual([f.rule_id for f in output.findings], [RULE_SPOF])
        self.assertIn("role assignments: throttled", output.notes)
        # In a region-scoped scan, edges with one end in scope stay; the out-of-region app is marked outside.
        outside = [n for n in scoped.stored["nodes"] if n.get("in_scope") is False]
        self.assertEqual([n["id"] for n in outside], [APP2])

    def test_skips_families_without_resources(self):
        queries = []

        class Arm:
            async def resource_graph(self, query, subscription_ids, **_):
                queries.append(query)
                return []

        asyncio.run(collector.collect(Arm(), [SUB], {}, resource_types={"microsoft.web/sites": 2}))
        self.assertTrue(any("virtualNetworkSubnetId" in q for q in queries))
        self.assertFalse(any("microsoft.network/privateendpoints" in q or "microsoft.web/serverfarms" in q for q in queries))
        queries.clear()
        asyncio.run(collector.collect(Arm(), [SUB], {}, resource_types={}))
        self.assertEqual(queries, [])  # no inventory, nothing to map


if __name__ == "__main__":
    unittest.main()
