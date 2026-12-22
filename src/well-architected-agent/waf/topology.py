"""Application topology: the dependency graph between resources, and the analysis computed over it.

Edges point from the dependent to its dependency (a web app -> its App Service plan, a caller -> the database it
calls). Configured edges come from Resource Graph and observed edges ("observed-call") from Application Insights;
the collector is in collectors/topology.py. Everything here is deterministic so the findings are explainable.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from .models import Finding, Pillar, Severity, Source, make_finding_id, parse_resource_id

if TYPE_CHECKING:  # pragma: no cover
    from .applications import AppIndex
    from .models import ScanResult
    from .profile import Profile

# ---------- Tiers and edge kinds ----------

EDGE, COMPUTE, DATA, EXTERNAL, NETWORK, MONITORING, OTHER = "edge", "compute", "data", "external", "network", "monitoring", "other"
TIERS = (EDGE, COMPUTE, DATA, EXTERNAL, NETWORK, MONITORING, OTHER)
TIER_BY_TYPE = {
    "microsoft.cdn/profiles": EDGE,
    "microsoft.cdn/profiles/endpoints": EDGE,
    "microsoft.cdn/profiles/afdendpoints": EDGE,
    "microsoft.network/frontdoors": EDGE,
    "microsoft.network/applicationgateways": EDGE,
    "microsoft.network/publicipaddresses": EDGE,
    "microsoft.network/loadbalancers": EDGE,
    "microsoft.network/trafficmanagerprofiles": EDGE,
    "microsoft.network/azurefirewalls": EDGE,
    "microsoft.apimanagement/service": EDGE,
    "microsoft.web/sites": COMPUTE,
    "microsoft.web/sites/slots": COMPUTE,
    "microsoft.web/serverfarms": COMPUTE,
    "microsoft.web/staticsites": COMPUTE,
    "microsoft.compute/virtualmachines": COMPUTE,
    "microsoft.compute/virtualmachinescalesets": COMPUTE,
    "microsoft.compute/availabilitysets": COMPUTE,
    "microsoft.compute/disks": COMPUTE,
    "microsoft.containerservice/managedclusters": COMPUTE,
    "microsoft.app/containerapps": COMPUTE,
    "microsoft.app/jobs": COMPUTE,
    "microsoft.app/managedenvironments": COMPUTE,
    "microsoft.containerinstance/containergroups": COMPUTE,
    "microsoft.logic/workflows": COMPUTE,
    "microsoft.sql/servers": DATA,
    "microsoft.sql/servers/databases": DATA,
    "microsoft.sql/servers/elasticpools": DATA,
    "microsoft.sql/managedinstances": DATA,
    "microsoft.documentdb/databaseaccounts": DATA,
    "microsoft.storage/storageaccounts": DATA,
    "microsoft.cache/redis": DATA,
    "microsoft.cache/redisenterprise": DATA,
    "microsoft.dbforpostgresql/flexibleservers": DATA,
    "microsoft.dbformysql/flexibleservers": DATA,
    "microsoft.keyvault/vaults": DATA,
    "microsoft.servicebus/namespaces": DATA,
    "microsoft.eventhub/namespaces": DATA,
    "microsoft.cognitiveservices/accounts": DATA,
    "microsoft.cognitiveservices/accounts/projects": DATA,
    "microsoft.search/searchservices": DATA,
    "microsoft.containerregistry/registries": DATA,
    "microsoft.appconfiguration/configurationstores": DATA,
    "microsoft.signalrservice/signalr": DATA,
    "microsoft.eventgrid/topics": DATA,
    "microsoft.insights/components": MONITORING,
    "microsoft.operationalinsights/workspaces": MONITORING,
    "external": EXTERNAL,
}
TYPE_LABELS = {
    "microsoft.web/sites": "App Service app",
    "microsoft.web/sites/slots": "deployment slot",
    "microsoft.web/serverfarms": "App Service plan",
    "microsoft.compute/virtualmachines": "virtual machine",
    "microsoft.compute/virtualmachinescalesets": "scale set",
    "microsoft.compute/disks": "managed disk",
    "microsoft.containerservice/managedclusters": "AKS cluster",
    "microsoft.app/containerapps": "container app",
    "microsoft.app/jobs": "container app job",
    "microsoft.app/managedenvironments": "Container Apps environment",
    "microsoft.sql/servers": "SQL server",
    "microsoft.sql/servers/databases": "SQL database",
    "microsoft.sql/servers/elasticpools": "SQL elastic pool",
    "microsoft.documentdb/databaseaccounts": "Cosmos DB account",
    "microsoft.storage/storageaccounts": "storage account",
    "microsoft.cache/redis": "Azure Cache for Redis",
    "microsoft.cache/redisenterprise": "Azure Managed Redis",
    "microsoft.dbforpostgresql/flexibleservers": "PostgreSQL flexible server",
    "microsoft.dbformysql/flexibleservers": "MySQL flexible server",
    "microsoft.keyvault/vaults": "key vault",
    "microsoft.servicebus/namespaces": "Service Bus namespace",
    "microsoft.eventhub/namespaces": "Event Hubs namespace",
    "microsoft.cognitiveservices/accounts": "AI services account",
    "microsoft.cognitiveservices/accounts/projects": "AI Foundry project",
    "microsoft.containerregistry/registries": "container registry",
    "microsoft.network/applicationgateways": "application gateway",
    "microsoft.network/frontdoors": "Front Door (classic)",
    "microsoft.cdn/profiles": "Front Door / CDN profile",
    "microsoft.network/publicipaddresses": "public IP address",
    "microsoft.network/virtualnetworks": "virtual network",
    "microsoft.network/virtualnetworks/subnets": "subnet",
    "microsoft.network/privateendpoints": "private endpoint",
    "microsoft.network/networkinterfaces": "network interface",
    "microsoft.network/networksecuritygroups": "network security group",
    "microsoft.insights/components": "Application Insights",
    "microsoft.operationalinsights/workspaces": "Log Analytics workspace",
    "external": "external endpoint",
}
# Nodes that run application code (or represent it, like an Application Insights component that is a caller).
WORKLOAD_TYPES = {
    "microsoft.web/sites", "microsoft.web/sites/slots", "microsoft.compute/virtualmachines", "microsoft.compute/virtualmachinescalesets",
    "microsoft.containerservice/managedclusters", "microsoft.app/containerapps", "microsoft.app/jobs",
    "microsoft.containerinstance/containergroups", "microsoft.logic/workflows",
}
# Edge kinds along which a failure of the target affects the source.
DEPENDENCY_KINDS = {"hosted-on", "observed-call", "rbac-access", "routes-to", "disk"}
NETWORK_KINDS = {"in-subnet", "part-of", "peered-with", "nsg", "network-interface", "public-ip", "private-link", "vnet-integration"}
# Lower number = kept first when the stored graph is trimmed.
KIND_PRIORITY = {"observed-call": 0, "hosted-on": 1, "routes-to": 1, "rbac-access": 2, "private-link": 2, "disk": 3,
                 "vnet-integration": 4, "in-subnet": 4, "network-interface": 5, "public-ip": 5, "telemetry": 5, "nsg": 6,
                 "part-of": 6, "peered-with": 6}

MAX_NODES = 2000
MAX_EDGES = 3000
MAX_STORED_CHARS = 900_000

# ---------- Analysis thresholds ----------

SPOF_MIN_DEPENDENTS = 2
SHARED_MIN_WORKLOADS = 3
FAILING_MIN_CALLS = 100
FAILING_RATE = 0.05
FAILING_HIGH_RATE = 0.20
SLOW_DATA_P95_MS = 1000
SLOW_OTHER_P95_MS = 3000
# Generation latency depends on prompt and output size, so AI services aren't checked for slow calls.
NO_SLOW_CHECK_TYPES = {"microsoft.cognitiveservices/accounts", "microsoft.cognitiveservices/accounts/projects"}
UPSTREAM_DEPTH = 4
PLATFORM_PLAN_TIERS = {"free", "shared", "dynamic", "flexconsumption", "elasticpremium"}

RULE_SPOF = "WAF-TOPO-001"
RULE_SHARED = "WAF-TOPO-002"
RULE_CROSS_REGION = "WAF-TOPO-003"
RULE_FAILING = "WAF-TOPO-004"
RULE_SLOW = "WAF-TOPO-005"
TOPOLOGY_RULES = {
    RULE_SPOF: ("Shared dependency without redundancy is a single point of failure", Pillar.RELIABILITY,
                "https://learn.microsoft.com/azure/well-architected/reliability/redundancy"),
    RULE_SHARED: ("Shared dependency has a large blast radius", Pillar.RELIABILITY,
                  "https://learn.microsoft.com/azure/well-architected/reliability/failure-mode-analysis"),
    RULE_CROSS_REGION: ("Cross-region dependency adds latency and failure modes", Pillar.PERFORMANCE,
                        "https://learn.microsoft.com/azure/well-architected/reliability/regions-availability-zones"),
    RULE_FAILING: ("Dependency calls are failing", Pillar.RELIABILITY,
                   "https://learn.microsoft.com/azure/well-architected/reliability/handle-transient-faults"),
    RULE_SLOW: ("Dependency calls are slow", Pillar.PERFORMANCE,
                "https://learn.microsoft.com/azure/well-architected/performance-efficiency/optimize-data-performance"),
}
ISSUE_KEYS = {RULE_SPOF: "single_points_of_failure", RULE_SHARED: "shared_dependencies", RULE_CROSS_REGION: "cross_region",
              RULE_FAILING: "failing_calls", RULE_SLOW: "slow_calls"}
SPOF_ADVICE = {
    "microsoft.web/serverfarms": "Run the plan on at least two instances (three with zone redundancy enabled), or spread the dependent apps across plans.",
    "microsoft.compute/virtualmachines": "Run the workload on a scale set or on several VMs across availability zones behind a load balancer.",
    "microsoft.compute/virtualmachinescalesets": "Run at least two instances across availability zones.",
    "microsoft.cache/redis": "Use the Standard or Premium tier with zone redundancy, or Azure Managed Redis with high availability.",
    "microsoft.cache/redisenterprise": "Enable high availability on the cache.",
    "microsoft.sql/servers/databases": "Enable zone redundancy on the database (or its elastic pool) and consider a failover group.",
    "microsoft.sql/servers/elasticpools": "Enable zone redundancy on the elastic pool.",
    "microsoft.storage/storageaccounts": "Use zone-redundant storage (ZRS or GZRS) instead of LRS.",
    "microsoft.documentdb/databaseaccounts": "Enable zone redundancy or add a second region.",
    "microsoft.network/applicationgateways": "Run at least two instances (autoscale minimum of 2) across availability zones.",
    "microsoft.dbforpostgresql/flexibleservers": "Enable zone-redundant high availability.",
    "microsoft.dbformysql/flexibleservers": "Enable zone-redundant high availability.",
    "microsoft.app/managedenvironments": "Use a zone-redundant Container Apps environment and run at least two replicas per app.",
    "microsoft.containerservice/managedclusters": "Run at least three nodes in the system node pool across availability zones.",
}


def tier_for(resource_type: str) -> str:
    rtype = resource_type.lower()
    if rtype in TIER_BY_TYPE:
        return TIER_BY_TYPE[rtype]
    return NETWORK if rtype.startswith("microsoft.network/") else OTHER


def type_label(resource_type: str) -> str:
    rtype = resource_type.lower()
    return TYPE_LABELS.get(rtype) or rtype.rsplit("/", 1)[-1]


def parent_id(resource_id: str) -> str:
    """The parent of a child resource ('.../virtualnetworks/v/subnets/s' -> '.../virtualnetworks/v'), else ''."""
    head, sep, tail = resource_id.rpartition("/providers/")
    parts = tail.split("/")
    return f"{head}{sep}{'/'.join(parts[:-2])}" if sep and len(parts) > 3 else ""


def slow_threshold_ms(target: "Node") -> int | None:
    """p95 latency above which observed calls to the target count as slow; None when not checked."""
    if target.type in NO_SLOW_CHECK_TYPES:
        return None
    return SLOW_DATA_P95_MS if target.tier == DATA else SLOW_OTHER_P95_MS


def is_failing(edge: "Edge") -> bool:
    """An observed call with enough volume and a failure rate at or above FAILING_RATE."""
    calls = int(edge.evidence.get("calls") or 0) if edge.kind == "observed-call" else 0
    return calls >= FAILING_MIN_CALLS and int(edge.evidence.get("failures") or 0) / calls >= FAILING_RATE


# ---------- Graph ----------


@dataclass
class Node:
    id: str
    name: str
    type: str
    location: str = ""
    tier: str = OTHER
    in_scope: bool = True
    props: dict[str, Any] = field(default_factory=dict)  # Redundancy-relevant properties from Resource Graph.

    @property
    def workload(self) -> bool:
        return self.type in WORKLOAD_TYPES


@dataclass
class Edge:
    source: str
    target: str
    kind: str
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class Graph:
    nodes: dict[str, Node] = field(default_factory=dict)
    edges: dict[tuple[str, str, str], Edge] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    truncated: dict[str, int] = field(default_factory=dict)

    def node(self, resource_id: str, name: str = "", rtype: str = "", location: str = "") -> Node:
        rid = resource_id.lower()
        existing = self.nodes.get(rid)
        if existing is None:
            parts = parse_resource_id(rid)
            rtype = (rtype or parts["resource_type"] or "external").lower()
            if not name and rtype == "microsoft.web/sites/slots":
                name = "/".join(rid.split("/")[-3::2])  # app/slot
            existing = self.nodes[rid] = Node(rid, name or parts["resource_name"] or rid, rtype, (location or "").lower(), tier_for(rtype))
        else:
            existing.name = name or existing.name
            existing.location = existing.location or (location or "").lower()
        return existing

    def add_edge(self, source: str, target: str, kind: str, evidence: dict[str, Any] | None = None) -> Edge | None:
        source, target = source.lower(), target.lower()
        if not source or not target or source == target:
            return None
        self.node(source)
        self.node(target)
        key = (source, target, kind)
        edge = self.edges.get(key)
        if edge is None:
            edge = self.edges[key] = Edge(source, target, kind, dict(evidence or {}))
        elif evidence:
            edge.evidence.update(evidence)
        return edge

    def outgoing(self) -> dict[str, list[Edge]]:
        result: dict[str, list[Edge]] = defaultdict(list)
        for edge in self.edges.values():
            result[edge.source].append(edge)
        return result

    def incoming(self) -> dict[str, list[Edge]]:
        result: dict[str, list[Edge]] = defaultdict(list)
        for edge in self.edges.values():
            result[edge.target].append(edge)
        return result

    def prune(self, in_scope: Any) -> None:
        """Mark nodes in or out of scope, then keep only edges with at least one end in scope and nodes with edges."""
        for node in self.nodes.values():
            node.in_scope = bool(in_scope(node))
        self.edges = {k: e for k, e in self.edges.items() if self.nodes[e.source].in_scope or self.nodes[e.target].in_scope}
        used = {e.source for e in self.edges.values()} | {e.target for e in self.edges.values()}
        self.nodes = {rid: n for rid, n in self.nodes.items() if rid in used}


# ---------- Redundancy ----------


def _truthy(value: Any) -> bool:
    return value is True or str(value).lower() == "true"


def _int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def single_point_reason(node: Node) -> str | None:
    """Why the resource has no redundancy (one instance, or nothing survives a zone outage), or None when it has
    redundancy or isn't evaluated. Uses only properties from Resource Graph."""
    p, rtype = node.props, node.type
    if not p:
        return None
    if "redundancy" in p:  # Already evaluated (a node loaded from a stored scan).
        return p["redundancy"] or None
    zones = p.get("zones") or []
    capacity = _int(p.get("capacity"))
    if rtype == "microsoft.web/serverfarms":
        if str(p.get("skuTier", "")).lower() in PLATFORM_PLAN_TIERS:
            return None
        if capacity is not None and capacity <= 1:
            return "runs on a single instance"
        return None if _truthy(p.get("zoneRedundant")) else "isn't zone-redundant"
    if rtype == "microsoft.compute/virtualmachines":
        return None if p.get("vmss") or p.get("availabilitySet") else "is a standalone VM (no scale set or availability set)"
    if rtype == "microsoft.compute/virtualmachinescalesets":
        return "runs on a single instance" if capacity is not None and capacity <= 1 else None
    if rtype == "microsoft.cache/redis":
        if str(p.get("skuName", "")).lower() == "basic":
            return "uses the Basic tier (no replica)"
        return None if len(zones) > 1 else "isn't zone-redundant"
    if rtype == "microsoft.cache/redisenterprise":
        return "has high availability disabled" if str(p.get("highAvailability", "")).lower() == "disabled" else None
    if rtype in ("microsoft.sql/servers/databases", "microsoft.sql/servers/elasticpools"):
        if str(p.get("skuTier", "")).lower() == "system" or node.name.lower().endswith("/master") or node.name.lower() == "master":
            return None
        return None if _truthy(p.get("zoneRedundant")) else "isn't zone-redundant"
    if rtype == "microsoft.storage/storageaccounts":
        return "uses locally redundant storage (LRS)" if str(p.get("skuName", "")).upper().endswith("_LRS") else None
    if rtype == "microsoft.documentdb/databaseaccounts":
        regions = _int(p.get("regions")) or 1
        return "is in a single region without zone redundancy" if regions <= 1 and not _truthy(p.get("cosmosZoneRedundant")) else None
    if rtype == "microsoft.network/applicationgateways":
        cap = _int(p.get("appGwCapacity"))
        minimum = _int(p.get("minCapacity"))
        return "runs on a single instance" if (cap == 1 and minimum is None) or minimum == 1 else None
    if rtype in ("microsoft.dbforpostgresql/flexibleservers", "microsoft.dbformysql/flexibleservers"):
        return "has high availability disabled" if str(p.get("haMode") or "disabled").lower() == "disabled" else None
    if rtype == "microsoft.app/managedenvironments":
        return None if _truthy(p.get("zoneRedundant")) else "isn't zone-redundant"
    if rtype == "microsoft.containerservice/managedclusters":
        count = _int(p.get("poolCount"))
        return "has a single node in its first node pool" if count is not None and count <= 1 else None
    return None


# ---------- Analysis ----------


def _upstream(graph: Graph, incoming: dict[str, list[Edge]], target: str, max_depth: int = UPSTREAM_DEPTH) -> dict[str, str]:
    """Nodes that depend on the target directly or transitively, mapped to the next hop toward it. Monitoring
    resources don't pass dependence on (access to Application Insights isn't a runtime dependency)."""
    nxt: dict[str, str] = {}
    queue = deque([(target, 0)])
    while queue:
        current, depth = queue.popleft()
        if depth >= max_depth or (current != target and graph.nodes[current].tier == MONITORING):
            continue
        for edge in incoming.get(current, []):
            if edge.kind in DEPENDENCY_KINDS and edge.source != target and edge.source not in nxt:
                nxt[edge.source] = current
                queue.append((edge.source, depth + 1))
    return nxt


def _path(graph: Graph, nxt: dict[str, str], start: str, target: str) -> str:
    names, current = [graph.nodes[start].name], start
    while current != target and current in nxt and len(names) < UPSTREAM_DEPTH + 2:
        current = nxt[current]
        names.append(graph.nodes[current].name)
    return " → ".join(names)


def _is_workload(graph: Graph, outgoing: dict[str, list[Edge]], rid: str) -> bool:
    node = graph.nodes[rid]
    return node.workload or any(e.kind == "observed-call" for e in outgoing.get(rid, []))


def _finding(rule_id: str, node: Node, severity: Severity, description: str, recommendation: str, evidence: dict[str, Any]) -> Finding:
    title, pillar, url = TOPOLOGY_RULES[rule_id]
    parts = parse_resource_id(node.id)
    return Finding(
        id=make_finding_id(Source.TOPOLOGY, rule_id, node.id),
        pillar=pillar, severity=severity, source=Source.TOPOLOGY, title=title, description=description,
        recommendation=recommendation, category="Topology", rule_id=rule_id, resource_id=node.id,
        resource_name=node.name, resource_type=parts["resource_type"] or node.type, resource_group=parts["resource_group"],
        subscription_id=parts["subscription_id"], location=node.location, learn_more_url=url, evidence=evidence,
    )


def _names(graph: Graph, ids: list[str], limit: int = 10) -> list[str]:
    return [graph.nodes[i].name for i in sorted(ids, key=lambda i: graph.nodes[i].name.lower())[:limit]]


def analyze(graph: Graph) -> list[Finding]:
    """Single points of failure, shared dependencies, cross-region dependencies, and failing or slow observed calls."""
    findings: list[Finding] = []
    incoming, outgoing = graph.incoming(), graph.outgoing()
    for rid, node in graph.nodes.items():
        if not node.in_scope or node.tier not in (EDGE, COMPUTE, DATA):
            continue
        if node.tier == EDGE:
            # Ingress is shared by the backends it routes to, so count those instead of upstream callers.
            nxt = {e.target: rid for e in outgoing.get(rid, []) if e.kind == "routes-to"}
        else:
            nxt = _upstream(graph, incoming, rid)
        if not nxt:
            continue
        workloads = [d for d in nxt if _is_workload(graph, outgoing, d)]
        groups = {parse_resource_id(d)["resource_group"] for d in workloads}
        label = type_label(node.type)
        if node.tier == EDGE:
            paths = [f"{node.name} → {graph.nodes[d].name}" for d in sorted(nxt)[:3]]
        else:
            paths = [_path(graph, nxt, d, rid) for d in sorted(nxt, key=lambda d: (-len(_path(graph, nxt, d, rid)), d))[:3]]
        reason = single_point_reason(node)
        if reason and len(nxt) >= SPOF_MIN_DEPENDENTS:
            names = _names(graph, list(nxt))
            findings.append(_finding(
                RULE_SPOF, node, Severity.HIGH if len(workloads) >= 3 else Severity.MEDIUM,
                f"{len(nxt)} resources depend on {label} '{node.name}', which {reason}: {', '.join(names)}"
                f"{'…' if len(nxt) > len(names) else ''}. A failure of this one resource affects all of them.",
                SPOF_ADVICE.get(node.type, "Add redundancy (multiple instances or a zone-redundant configuration), or reduce what depends on it."),
                {"redundancy": reason, "dependent_count": len(nxt), "dependents": names, "workloads": len(workloads), "paths": paths},
            ))
        elif not reason and node.tier == DATA:
            # Shared dependencies count direct dependents only, so a chain of calls doesn't inflate the blast radius.
            workloads = [d for d in _upstream(graph, incoming, rid, max_depth=1) if _is_workload(graph, outgoing, d)]
            groups = {parse_resource_id(d)["resource_group"] for d in workloads}
            if not (len(workloads) >= SHARED_MIN_WORKLOADS or (len(workloads) >= 2 and len(groups) >= 2)):
                continue
            names = _names(graph, workloads)
            findings.append(_finding(
                RULE_SHARED, node, Severity.MEDIUM if len(workloads) >= 5 else Severity.LOW,
                f"{len(workloads)} workloads in {len(groups)} resource group(s) depend on {label} '{node.name}': {', '.join(names)}"
                f"{'…' if len(workloads) > len(names) else ''}. An outage, throttling, or a bad change to it affects all of them at once.",
                "Confirm the dependency is intended. Isolate critical workloads with their own instance, or add per-caller limits, "
                "health monitoring, and a tested failover plan for this resource.",
                {"dependent_count": len(workloads), "dependents": names, "resource_groups": sorted(g for g in groups if g)},
            ))

    cross: dict[str, list[dict[str, Any]]] = defaultdict(list)
    observed_failing: dict[str, list[dict[str, Any]]] = defaultdict(list)
    observed_slow: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for edge in graph.edges.values():
        source, target = graph.nodes[edge.source], graph.nodes[edge.target]
        if (edge.kind in DEPENDENCY_KINDS and source.in_scope and target.tier == DATA and source.location and target.location
                and "global" not in (source.location, target.location) and source.location != target.location
                and _is_workload(graph, outgoing, source.id)):
            cross[source.id].append({"dependency": target.name, "dependency_region": target.location, "kind": edge.kind})
        if edge.kind != "observed-call":
            continue
        calls, failures = int(edge.evidence.get("calls") or 0), int(edge.evidence.get("failures") or 0)
        if calls < FAILING_MIN_CALLS:
            continue
        # Report on the dependency when it's a known resource, else on the caller (for example a third-party API).
        owner = target.id if target.tier != EXTERNAL and target.in_scope else source.id
        call = {"caller": source.name, "dependency": target.name, "calls": calls, "failures": failures,
                "failure_rate": edge.evidence.get("failure_rate"), "p95_ms": edge.evidence.get("p95_ms"),
                "dependency_type": edge.evidence.get("dependency_type")}
        if is_failing(edge):
            observed_failing[owner].append(call)
        p95 = float(edge.evidence.get("p95_ms") or 0)
        threshold = slow_threshold_ms(target)
        if threshold is not None and p95 >= threshold:
            observed_slow[owner].append(call)

    for rid, items in cross.items():
        node = graph.nodes[rid]
        regions = sorted({i["dependency_region"] for i in items})
        findings.append(_finding(
            RULE_CROSS_REGION, node, Severity.MEDIUM,
            f"{type_label(node.type).capitalize()} '{node.name}' in {node.location} depends on "
            f"{', '.join(sorted({i['dependency'] for i in items}))} in {', '.join(regions)}. Every call crosses regions, which adds "
            "latency and egress cost, and an outage in either region breaks the workload.",
            "Co-locate the workload and its data in the same region, or use a regional replica of the data "
            "(for example a read replica or geo-replicated account) close to the caller.",
            {"workload_region": node.location, "dependencies": items[:10]},
        ))
    for rid, calls in observed_failing.items():
        node = graph.nodes[rid]
        worst = max(c["failures"] / c["calls"] for c in calls)
        findings.append(_finding(
            RULE_FAILING, node, Severity.HIGH if worst >= FAILING_HIGH_RATE else Severity.MEDIUM,
            "Application Insights recorded failing dependency calls over the last 7 days: "
            + "; ".join(f"{c['caller']} → {c['dependency']}: {c['failures']} of {c['calls']} failed" for c in calls[:5]) + ".",
            "Check the dependency's health and the failed calls in Application Insights. Add retries with backoff for transient "
            "faults, timeouts, and a circuit breaker so failures don't cascade to callers.",
            {"calls": calls[:10], "worst_failure_rate": round(worst, 4)},
        ))
    for rid, calls in observed_slow.items():
        node = graph.nodes[rid]
        findings.append(_finding(
            RULE_SLOW, node, Severity.MEDIUM,
            "Application Insights recorded slow dependency calls over the last 7 days (95th percentile): "
            + "; ".join(f"{c['caller']} → {c['dependency']}: {c['p95_ms']} ms over {c['calls']} calls" for c in calls[:5]) + ".",
            "Investigate the slow calls in Application Insights (queries, payload size, throttling, cross-region hops), then tune "
            "the dependency's tier, indexing, caching, or connection reuse.",
            {"calls": calls[:10]},
        ))
    return findings


def link_related(findings: list[Finding]) -> None:
    """Point each topology finding at the other findings on the same resource and pillar (for example Advisor's zone
    redundancy finding on the plan behind a single point of failure)."""
    by_resource: dict[tuple[str, str], list[str]] = defaultdict(list)
    for finding in findings:
        if finding.source != Source.TOPOLOGY:
            by_resource[(finding.resource_id.lower(), finding.pillar.value)].append(finding.id)
    for finding in findings:
        if finding.source == Source.TOPOLOGY and (related := by_resource.get((finding.resource_id.lower(), finding.pillar.value))):
            finding.evidence["related_findings"] = related[:5]


# ---------- Storage ----------


def to_stored(graph: Graph) -> dict[str, Any]:
    """A compact copy for ScanResult.topology: nodes once, edges by node index, capped in count and size."""
    edges = sorted(graph.edges.values(), key=lambda e: (KIND_PRIORITY.get(e.kind, 9), -int(e.evidence.get("calls") or 0)))
    truncated = dict(graph.truncated)
    if len(edges) > MAX_EDGES:
        truncated["edges"] = truncated.get("edges", 0) + len(edges) - MAX_EDGES
        edges = edges[:MAX_EDGES]
    while True:
        ids: dict[str, int] = {}
        for edge in edges:
            for rid in (edge.source, edge.target):
                ids.setdefault(rid, len(ids))
        if len(ids) > MAX_NODES:
            dropped = len(edges) - max(len(edges) * MAX_NODES // len(ids), 1)
            truncated["edges"] = truncated.get("edges", 0) + dropped
            edges = edges[: len(edges) - dropped]
            continue
        nodes = []
        for rid in ids:
            node = graph.nodes[rid]
            item: dict[str, Any] = {"id": node.id, "name": node.name, "type": node.type, "location": node.location, "tier": node.tier}
            if not node.in_scope:
                item["in_scope"] = False
            if reason := single_point_reason(node):
                item["redundancy"] = reason
            nodes.append(item)
        stored_edges = []
        for edge in edges:
            item = {"source": ids[edge.source], "target": ids[edge.target], "kind": edge.kind}
            if edge.evidence:
                item["evidence"] = edge.evidence
            stored_edges.append(item)
        stored = {"version": 1, "nodes": nodes, "edges": stored_edges, "notes": graph.notes[:20]}
        if truncated:
            stored["truncated"] = truncated
        if len(edges) <= 1 or len(json.dumps(stored, separators=(",", ":"), default=str)) <= MAX_STORED_CHARS:
            return stored
        dropped = len(edges) // 4
        truncated["edges"] = truncated.get("edges", 0) + dropped
        edges = edges[: len(edges) - dropped]


def from_stored(stored: dict[str, Any] | None) -> Graph:
    graph = Graph()
    if not stored:
        return graph
    nodes = stored.get("nodes") or []
    for item in nodes:
        node = graph.node(item["id"], item.get("name", ""), item.get("type", ""), item.get("location", ""))
        node.tier = item.get("tier") or node.tier
        node.in_scope = item.get("in_scope", True)
        if item.get("redundancy"):
            node.props["redundancy"] = item["redundancy"]
    for item in stored.get("edges") or []:
        try:
            source, target = nodes[item["source"]]["id"], nodes[item["target"]]["id"]
        except (IndexError, KeyError, TypeError):
            continue
        graph.add_edge(source, target, item.get("kind", ""), item.get("evidence"))
    graph.notes = list(stored.get("notes") or [])
    graph.truncated = dict(stored.get("truncated") or {})
    return graph


# ---------- Views ----------


def application_subgraph(graph: Graph, index: "AppIndex", app_name: str) -> Graph:
    """The application's resources plus their direct dependencies and dependents (one hop)."""
    app = next((a for a in index.apps if a.name.lower() == app_name.lower()), None)
    members = {rid for rid in graph.nodes if app is not None and app in index.apps_for(rid)}
    keep = set(members)
    for edge in graph.edges.values():
        if edge.source in members or edge.target in members:
            keep.update((edge.source, edge.target))
    sub = Graph(notes=list(graph.notes), truncated=dict(graph.truncated))
    sub.nodes = {rid: graph.nodes[rid] for rid in keep}
    sub.edges = {k: e for k, e in graph.edges.items() if e.source in keep and e.target in keep
                 and (e.source in members or e.target in members)}
    return sub


def _issue(finding: Finding, status: str | None) -> dict[str, Any]:
    evidence = finding.evidence
    item = {"finding_id": finding.id, "rule_id": finding.rule_id, "title": finding.title, "severity": finding.severity.value,
            "pillar": finding.pillar.value, "resource": finding.resource_name, "resource_id": finding.resource_id,
            "summary": finding.description}
    for key in ("redundancy", "dependent_count", "dependents", "paths", "dependencies", "calls", "related_findings"):
        if key in evidence:
            item[key] = evidence[key]
    if status and status != "Open":
        item["status"] = status
    return item


def topology_view(scan: "ScanResult", profile: "Profile", application: str | None = None, *, include_network: bool = True,
                  detail: bool = True, tracking: dict[str, Any] | None = None) -> dict[str, Any]:
    """Nodes by tier, edges, and topology issues for the whole scan or one application. With detail=False the
    result is a compact summary for the agent (names instead of IDs, capped lists)."""
    from .applications import AppIndex
    from .tracking import status_of

    stored = scan.topology or {}
    if not stored.get("nodes"):
        return {"scan_id": scan.scan_id, "available": False,
                "note": "This scan has no topology. Run a new scan to map dependencies between resources."}
    graph = from_stored(stored)
    locations = {**{rid: n.location for rid, n in graph.nodes.items() if n.location}, **scan.resource_locations}
    index = AppIndex(profile.applications, scan.resource_tags, locations)
    if application:
        app = profile.application(application)
        if app is None:
            raise KeyError(application)
        graph = application_subgraph(graph, index, app.name)
        application = app.name
    if not include_network:
        graph.edges = {k: e for k, e in graph.edges.items() if e.kind not in NETWORK_KINDS and e.kind != "telemetry"}
        used = {e.source for e in graph.edges.values()} | {e.target for e in graph.edges.values()}
        graph.nodes = {rid: n for rid, n in graph.nodes.items() if rid in used}

    tracking = tracking or {}
    findings_by_resource: dict[str, list[Finding]] = defaultdict(list)
    for finding in scan.findings:
        if finding.resource_id.lower() in graph.nodes:
            findings_by_resource[finding.resource_id.lower()].append(finding)
    issues: dict[str, list[dict[str, Any]]] = {key: [] for key in ISSUE_KEYS.values()}
    for finding in scan.findings:
        if finding.source == Source.TOPOLOGY and finding.rule_id in ISSUE_KEYS and finding.resource_id.lower() in graph.nodes:
            issues[ISSUE_KEYS[finding.rule_id]].append(_issue(finding, status_of(tracking, finding.id).value if tracking else None))

    apps_by_node = {rid: [a.name for a in index.apps_for(rid)] for rid in graph.nodes}
    by_tier = Counter(n.tier for n in graph.nodes.values())
    by_kind = Counter(e.kind for e in graph.edges.values())
    result: dict[str, Any] = {
        "scan_id": scan.scan_id, "available": True, "application": application,
        "applications": [a.name for a in profile.applications],
        "counts": {"nodes": len(graph.nodes), "edges": len(graph.edges), "by_tier": dict(by_tier), "by_kind": dict(by_kind)},
        "issues": issues, "notes": graph.notes, "direction": "Edges point from the dependent to its dependency.",
    }
    if graph.truncated:
        result["truncated"] = graph.truncated
    ordered = sorted(graph.nodes.values(), key=lambda n: (TIERS.index(n.tier) if n.tier in TIERS else 99, n.type, n.name.lower()))
    if detail:
        result["nodes"] = [
            {"id": n.id, "name": n.name, "type": n.type, "type_label": type_label(n.type), "tier": n.tier, "location": n.location,
             "in_scope": n.in_scope, "redundancy": n.props.get("redundancy"),
             "applications": apps_by_node.get(n.id, []),
             "findings": [{"id": f.id, "title": f.title, "severity": f.severity.value, "pillar": f.pillar.value, "source": f.source.value,
                           "rule_id": f.rule_id} for f in findings_by_resource.get(n.id, [])[:8]],
             "finding_count": len(findings_by_resource.get(n.id, []))}
            for n in ordered
        ]
        result["edges"] = [{"source": e.source, "target": e.target, "kind": e.kind, "evidence": e.evidence,
                            "failing": is_failing(e)} for e in graph.edges.values()]
        return result
    tiers: dict[str, list[str]] = defaultdict(list)
    for n in ordered:
        if len(tiers[n.tier]) < 30:
            extra = f", {n.props['redundancy']}" if n.props.get("redundancy") else ""
            tiers[n.tier].append(f"{n.name} ({type_label(n.type)}, {n.location or 'no region'}{extra})")
    result["tiers"] = dict(tiers)
    edges = sorted(graph.edges.values(), key=lambda e: (KIND_PRIORITY.get(e.kind, 9), graph.nodes[e.source].name))
    result["edges"] = [
        f"{graph.nodes[e.source].name} → {graph.nodes[e.target].name} ({e.kind}"
        + (f", {e.evidence.get('calls')} calls, {e.evidence.get('failures')} failed, p95 {e.evidence.get('p95_ms')} ms" if e.kind == "observed-call" else "")
        + (f", role {e.evidence.get('role')}" if e.kind == "rbac-access" and e.evidence.get("role") else "") + ")"
        for e in edges[:150]
    ]
    if len(edges) > 150:
        result["edges_omitted"] = len(edges) - 150
    return result
