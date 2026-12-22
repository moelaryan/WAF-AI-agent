"""Collects the application topology: configured dependencies from Resource Graph, observed calls from Application Insights.

One Resource Graph query per edge family (capped at MAX_ROWS rows); a failed family is recorded in the notes and the
rest of the graph is still built. Edges point from the dependent to its dependency. Edges are kept only when at least
one end is in the scanned inventory (and, for region-scoped scans, in the selected regions).
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Awaitable, Iterable

from ..arm import ArmClient, ArmError
from ..topology import Graph, Node, analyze, parent_id, to_stored
from . import CollectorOutput
from .inventory import in_regions

logger = logging.getLogger(__name__)

MAX_ROWS = 5000
OBSERVED_DAYS = 7
MAX_OBSERVED_ROWS = 500
MAX_WORKSPACES = 20
MAX_EXTERNAL_TARGETS = 50
MAX_FRONT_DOOR_PROFILES = 20
WORKSPACE_QUERY_API = "2020-08-01"
COMPONENT_QUERY_API = "2020-02-02"
FRONT_DOOR_API = "2024-02-01"
ROLE_DEFINITION_API = "2022-04-01"
MAX_ROLE_LOOKUPS = 30

NODE_TYPES = (
    "microsoft.web/sites", "microsoft.web/serverfarms", "microsoft.compute/virtualmachines", "microsoft.compute/virtualmachinescalesets",
    "microsoft.cache/redis", "microsoft.cache/redisenterprise", "microsoft.sql/servers", "microsoft.sql/servers/databases",
    "microsoft.sql/servers/elasticpools", "microsoft.storage/storageaccounts", "microsoft.documentdb/databaseaccounts",
    "microsoft.network/applicationgateways", "microsoft.dbforpostgresql/flexibleservers", "microsoft.dbformysql/flexibleservers",
    "microsoft.app/managedenvironments", "microsoft.app/containerapps", "microsoft.containerservice/managedclusters",
    "microsoft.keyvault/vaults", "microsoft.servicebus/namespaces", "microsoft.eventhub/namespaces", "microsoft.cognitiveservices/accounts",
    "microsoft.network/publicipaddresses", "microsoft.insights/components", "microsoft.cdn/profiles", "microsoft.network/frontdoors",
)
NODES_QUERY = """
resources
| where type in~ (__TYPES__)
| project id = tolower(id), name, type = tolower(type), location = tolower(location), kind,
    skuName = tostring(sku.name), skuTier = tostring(sku.tier), capacity = sku.capacity, zones,
    zoneRedundant = properties.zoneRedundant, availabilitySet = tolower(tostring(properties.availabilitySet.id)),
    vmss = tolower(tostring(properties.virtualMachineScaleSet.id)), haMode = tostring(properties.highAvailability.mode),
    highAvailability = tostring(properties.highAvailability), regions = array_length(properties.locations),
    cosmosZoneRedundant = properties.locations[0].isZoneRedundant, appGwCapacity = properties.sku.capacity,
    minCapacity = properties.autoscaleConfiguration.minCapacity, customSubDomain = tolower(tostring(properties.customSubDomainName)),
    hostNames = properties.hostNames, fqdn = tolower(tostring(properties.configuration.ingress.fqdn)),
    pipFqdn = tolower(tostring(properties.dnsSettings.fqdn)), ipAddress = tostring(properties.ipAddress),
    ipConfiguration = tolower(tostring(properties.ipConfiguration.id)), poolCount = properties.agentPoolProfiles[0]['count']
"""
WEB_QUERY = """
resources
| where type =~ 'microsoft.web/sites'
| project id = tolower(id), plan = tolower(tostring(properties.serverFarmId)), subnet = tolower(tostring(properties.virtualNetworkSubnetId))
"""
PRIVATE_ENDPOINT_QUERY = """
resources
| where type =~ 'microsoft.network/privateendpoints'
| project id = tolower(id), subnet = tolower(tostring(properties.subnet.id)),
    connections = array_concat(properties.privateLinkServiceConnections, properties.manualPrivateLinkServiceConnections)
"""
NIC_QUERY = """
resources
| where type =~ 'microsoft.network/networkinterfaces' and isempty(properties.privateEndpoint.id)
| project id = tolower(id), vm = tolower(tostring(properties.virtualMachine.id)), nsg = tolower(tostring(properties.networkSecurityGroup.id)),
    ipConfigurations = properties.ipConfigurations
"""
VM_QUERY = """
resources
| where type =~ 'microsoft.compute/virtualmachines'
| project id = tolower(id), osDisk = tolower(tostring(properties.storageProfile.osDisk.managedDisk.id)),
    dataDisks = properties.storageProfile.dataDisks
"""
VNET_QUERY = """
resources
| where type =~ 'microsoft.network/virtualnetworks'
| project id = tolower(id), location = tolower(location), subnets = properties.subnets, peerings = properties.virtualNetworkPeerings
"""
CONTAINER_QUERY = """
resources
| where type in~ ('microsoft.containerservice/managedclusters', 'microsoft.app/containerapps', 'microsoft.app/jobs', 'microsoft.app/managedenvironments')
| project id = tolower(id), type = tolower(type), pools = properties.agentPoolProfiles,
    environment = tolower(coalesce(tostring(properties.managedEnvironmentId), tostring(properties.environmentId))),
    infrastructureSubnet = tolower(tostring(properties.vnetConfiguration.infrastructureSubnetId))
"""
SQL_QUERY = """
resources
| where type =~ 'microsoft.sql/servers/databases'
| project id = tolower(id), elasticPool = tolower(tostring(properties.elasticPoolId))
"""
MONITORING_QUERY = """
resources
| where type =~ 'microsoft.insights/components'
| project id = tolower(id), name, workspace = tolower(tostring(properties.WorkspaceResourceId))
"""
INGRESS_QUERY = """
resources
| where type in~ ('microsoft.network/applicationgateways', 'microsoft.network/frontdoors', 'microsoft.cdn/profiles/endpoints')
| project id = tolower(id), type = tolower(type), pools = properties.backendAddressPools,
    gatewaySubnets = properties.gatewayIPConfigurations, frontends = properties.frontendIPConfigurations,
    backendPools = properties.backendPools, origins = properties.origins
"""
FRONT_DOOR_PROFILES_QUERY = """
resources
| where type =~ 'microsoft.cdn/profiles' and tostring(sku.name) endswith '_AzureFrontDoor'
| project id = tolower(id)
"""
IDENTITY_QUERY = """
resources
| where isnotempty(identity) and (isnotempty(identity.principalId) or isnotempty(identity.userAssignedIdentities))
| project id = tolower(id), principalId = tolower(tostring(identity.principalId)), assigned = bag_keys(identity.userAssignedIdentities)
"""
USER_IDENTITY_QUERY = """
resources
| where type =~ 'microsoft.managedidentity/userassignedidentities'
| project id = tolower(id), principalId = tolower(tostring(properties.principalId))
"""
ROLE_ASSIGNMENT_QUERY = """
authorizationresources
| where type =~ 'microsoft.authorization/roleassignments'
| extend scope = tolower(tostring(properties.scope))
| where scope startswith '/subscriptions/' and scope contains '/providers/'
| where tostring(properties.principalType) =~ 'ServicePrincipal'
| project principalId = tolower(tostring(properties.principalId)), scope,
    role = tolower(tostring(split(tostring(properties.roleDefinitionId), '/')[-1]))
"""
WORKSPACE_KQL = """
AppDependencies
| where TimeGenerated > ago({days}d) and _ResourceId in~ ({ids})
| where DependencyType !in~ ('InProc', 'N/A', '') and isnotempty(Target)
| summarize calls = sum(ItemCount), failures = sumif(ItemCount, Success == false), p95_ms = percentile(DurationMs, 95)
    by component = tolower(_ResourceId), role = AppRoleName, target = Target, dependency_type = DependencyType
| top {limit} by calls
"""
COMPONENT_KQL = """
dependencies
| where timestamp > ago({days}d)
| where type !in~ ('InProc', 'N/A', '') and isnotempty(target)
| summarize calls = sum(itemCount), failures = sumif(itemCount, success == false), p95_ms = percentile(duration, 95)
    by role = cloud_RoleName, target, dependency_type = type
| top {limit} by calls
"""
# Common built-in roles, so edges read "Key Vault Secrets User" rather than a GUID.
ROLE_NAMES = {
    "4633458b-17de-408a-b874-0445c86b69e6": "Key Vault Secrets User",
    "00482a5a-887f-4fb3-b363-3b7fe8e74483": "Key Vault Administrator",
    "12338af0-0e69-4776-bea7-57ae8d297424": "Key Vault Crypto User",
    "ba92f5b4-2d11-453d-a403-e96b0029c9fe": "Storage Blob Data Contributor",
    "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1": "Storage Blob Data Reader",
    "b7e6dc6d-f1e8-4753-8033-0f276bb0955b": "Storage Blob Data Owner",
    "974c5e8b-45b9-4653-ba55-5f855dd0fb88": "Storage Queue Data Contributor",
    "0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3": "Storage Table Data Contributor",
    "69566ab7-960f-475b-8e7c-b3118f30c6bd": "Storage File Data Privileged Contributor",
    "090c5cfd-751d-490a-894a-3ce6f1109419": "Azure Service Bus Data Owner",
    "69a216fc-b8fb-44d8-bc22-1f3c2cd27a39": "Azure Service Bus Data Sender",
    "4f6d3b9b-027b-4f4c-9142-0e5a2a2247e0": "Azure Service Bus Data Receiver",
    "2b629674-e913-4c01-ae53-ef4638d8f975": "Azure Event Hubs Data Sender",
    "a638d3c7-ab3a-418d-83e6-5f17a39d4fde": "Azure Event Hubs Data Receiver",
    "5e0bd9bd-7b93-4f28-af87-19fc36ad61bd": "Cognitive Services OpenAI User",
    "a97b65f3-24c7-4388-baec-2e87135dc908": "Cognitive Services User",
    "53ca6127-db72-4b80-b1b0-d745d6d5456d": "Azure AI User",
    "7f951dda-4ed3-4680-a7ca-43fe172d538d": "AcrPull",
    "8311e382-0749-4cb8-b61a-304f252e45ec": "AcrPush",
    "00000000-0000-0000-0000-000000000002": "Cosmos DB Built-in Data Contributor",
    "5bd9cd88-fe45-4216-938b-f97437e15450": "DocumentDB Account Contributor",
    "3913510d-42f4-4e42-8a64-420c390055eb": "Monitoring Metrics Publisher",
    "43d0d8ad-25c7-4714-9337-8ba259a9fe05": "Monitoring Reader",
    "acdd72a7-3385-48ef-bd42-f606fba81ae7": "Reader",
    "b24988ac-6180-42a0-ab88-20f7382dd24c": "Contributor",
    "8e3af657-a8ff-443c-a75c-2fe8c4bcb635": "Owner",
    "516239f1-63e1-4d78-a4de-a74fb236a071": "App Configuration Data Reader",
    "1407120a-92aa-4202-b7e9-c0e197c71c8f": "Search Index Data Reader",
    "8ebe5a00-799e-43f5-93ac-243d3dce84a7": "Search Index Data Contributor",
}
# Hostname suffix -> resource types it can belong to; the first label is the resource name.
HOST_SUFFIXES = (
    (".database.windows.net", ("microsoft.sql/servers",)),
    (".redis.cache.windows.net", ("microsoft.cache/redis",)),
    (".redis.azure.net", ("microsoft.cache/redisenterprise",)),
    (".redisenterprise.cache.azure.net", ("microsoft.cache/redisenterprise",)),
    (".documents.azure.com", ("microsoft.documentdb/databaseaccounts",)),
    (".blob.core.windows.net", ("microsoft.storage/storageaccounts",)),
    (".queue.core.windows.net", ("microsoft.storage/storageaccounts",)),
    (".table.core.windows.net", ("microsoft.storage/storageaccounts",)),
    (".file.core.windows.net", ("microsoft.storage/storageaccounts",)),
    (".dfs.core.windows.net", ("microsoft.storage/storageaccounts",)),
    (".vault.azure.net", ("microsoft.keyvault/vaults",)),
    (".servicebus.windows.net", ("microsoft.servicebus/namespaces", "microsoft.eventhub/namespaces")),
    (".openai.azure.com", ("microsoft.cognitiveservices/accounts",)),
    (".cognitiveservices.azure.com", ("microsoft.cognitiveservices/accounts",)),
    (".services.ai.azure.com", ("microsoft.cognitiveservices/accounts",)),
    (".azurewebsites.net", ("microsoft.web/sites",)),
    (".postgres.database.azure.com", ("microsoft.dbforpostgresql/flexibleservers",)),
    (".mysql.database.azure.com", ("microsoft.dbformysql/flexibleservers",)),
)
CALLER_TYPES = ("microsoft.web/sites", "microsoft.app/containerapps", "microsoft.app/jobs", "microsoft.compute/virtualmachines",
                "microsoft.compute/virtualmachinescalesets", "microsoft.containerservice/managedclusters")


@dataclass
class TopologyOutput(CollectorOutput):
    stored: dict[str, Any] | None = None


def nodes_query(types: tuple[str, ...]) -> str:
    """Redundancy-relevant properties and hostnames for resources of the given (known, constant) types."""
    return NODES_QUERY.replace("__TYPES__", ", ".join(f"'{t}'" for t in types) or "''")


def _ids(value: Any, key_path: tuple[str, ...]) -> list[str]:
    """IDs at key_path inside each item of a list (for example properties.subnet.id of each IP configuration)."""
    found = []
    for item in value if isinstance(value, list) else []:
        current: Any = item
        for key in key_path:
            current = current.get(key) if isinstance(current, dict) else None
        if isinstance(current, str) and current:
            found.append(current.lower())
    return found


def _strip_child(resource_id: str, child: str) -> str:
    """'.../networkinterfaces/n/ipconfigurations/c' -> '.../networkinterfaces/n' for child='/ipconfigurations/'."""
    rid = resource_id.lower()
    return rid.split(child, 1)[0] if child in rid else rid


def target_host(target: str) -> str:
    """Hostname from an Application Insights dependency target ('srv.database.windows.net | db', 'https://h:443/p')."""
    text = (target or "").split(" | ", 1)[0].strip().lower()
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0]
    if text.count(":") == 1:
        text = text.split(":", 1)[0]
    return "" if not text or " " in text or text in ("unknown", "localhost") else text


class Resolver:
    """Maps hostnames, IP addresses, and role names to resources in the graph's node index."""

    def __init__(self, nodes: dict[str, Node], nic_ips: dict[str, str]):
        self.by_type_name: dict[tuple[str, str], str] = {}
        self.by_host: dict[str, str] = {}
        self.by_name: dict[str, list[str]] = defaultdict(list)
        self.sql_databases: dict[tuple[str, str], str] = {}
        self.by_ip = dict(nic_ips)
        for rid, node in nodes.items():
            name = node.name.lower()
            self.by_type_name.setdefault((node.type, name), rid)
            p = node.props
            if node.type == "microsoft.cognitiveservices/accounts" and p.get("customSubDomain"):
                self.by_type_name.setdefault((node.type, p["customSubDomain"]), rid)
            for host in p.get("hostNames") or []:
                self.by_host.setdefault(str(host).lower(), rid)
            if p.get("fqdn"):
                self.by_host.setdefault(p["fqdn"], rid)
            if node.type == "microsoft.network/publicipaddresses":
                owner = self._ip_owner(p.get("ipConfiguration", "")) or rid
                if p.get("pipFqdn"):
                    self.by_host.setdefault(p["pipFqdn"], owner)
                if p.get("ipAddress"):
                    self.by_ip.setdefault(p["ipAddress"], owner)
            if node.type == "microsoft.sql/servers/databases" and "/" in node.name:
                server, database = node.name.lower().split("/", 1)
                self.sql_databases[(server, database)] = rid
            elif node.type == "microsoft.sql/servers/databases":
                self.sql_databases[(rid.split("/servers/", 1)[1].split("/", 1)[0], name)] = rid
            if node.type in CALLER_TYPES:
                self.by_name[name].append(rid)

    @staticmethod
    def _ip_owner(ip_configuration: str) -> str:
        """The resource a public IP is attached to (application gateway, load balancer, or NIC)."""
        if "/frontendipconfigurations/" in ip_configuration:
            return _strip_child(ip_configuration, "/frontendipconfigurations/")
        if "/ipconfigurations/" in ip_configuration:
            return _strip_child(ip_configuration, "/ipconfigurations/")
        return ""

    def host(self, host: str, database: str = "") -> str:
        if not host:
            return ""
        if host in self.by_host:
            return self.by_host[host]
        if host in self.by_ip:
            return self.by_ip[host]
        for suffix, types in HOST_SUFFIXES:
            if host.endswith(suffix):
                name = host[: -len(suffix)].split(".")[-1] if suffix == ".redis.azure.net" else host.split(".", 1)[0]
                if types[0] == "microsoft.sql/servers" and database and (db := self.sql_databases.get((name, database.lower()))):
                    return db
                for rtype in types:
                    if rid := self.by_type_name.get((rtype, name)):
                        return rid
        return ""

    def role(self, role: str) -> str:
        matches = self.by_name.get((role or "").strip().lower(), [])
        return matches[0] if len(matches) == 1 else ""


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


# ---------- Edge families ----------


def add_web(graph: Graph, rows: list[dict[str, Any]]) -> None:
    for row in rows:
        if row.get("plan"):
            graph.add_edge(row["id"], row["plan"], "hosted-on")
        if row.get("subnet"):
            graph.add_edge(row["id"], row["subnet"], "vnet-integration")


def add_private_endpoints(graph: Graph, rows: list[dict[str, Any]]) -> None:
    for row in rows:
        for target in _ids(row.get("connections"), ("properties", "privateLinkServiceId")):
            graph.add_edge(row["id"], target, "private-link")
        if row.get("subnet"):
            graph.add_edge(row["id"], row["subnet"], "in-subnet")


def add_nics(graph: Graph, rows: list[dict[str, Any]], nic_ips: dict[str, str]) -> dict[str, str]:
    """NIC edges; returns NIC -> VM so backends behind a NIC resolve to the VM."""
    nic_vm: dict[str, str] = {}
    for row in rows:
        nic, vm = row["id"], row.get("vm") or ""
        if vm:
            graph.add_edge(vm, nic, "network-interface")
            nic_vm[nic] = vm
        for subnet in _ids(row.get("ipConfigurations"), ("properties", "subnet", "id")):
            graph.add_edge(nic, subnet, "in-subnet")
        for pip in _ids(row.get("ipConfigurations"), ("properties", "publicIPAddress", "id")):
            graph.add_edge(nic, pip, "public-ip")
        if row.get("nsg"):
            graph.add_edge(nic, row["nsg"], "nsg")
        for config in row.get("ipConfigurations") or []:
            ip = ((config or {}).get("properties") or {}).get("privateIPAddress") if isinstance(config, dict) else None
            if ip:
                nic_ips[str(ip)] = vm or nic
    return nic_vm


def add_vms(graph: Graph, rows: list[dict[str, Any]]) -> None:
    for row in rows:
        disks = ([row["osDisk"]] if row.get("osDisk") else []) + _ids(row.get("dataDisks"), ("managedDisk", "id"))
        for disk in disks:
            graph.add_edge(row["id"], disk, "disk")


def add_vnets(graph: Graph, rows: list[dict[str, Any]]) -> None:
    for row in rows:
        graph.node(row["id"], location=row.get("location", ""))
        for subnet in row.get("subnets") or []:
            if not isinstance(subnet, dict) or not subnet.get("id"):
                continue
            sid = str(subnet["id"]).lower()
            graph.node(sid, location=row.get("location", ""))
            graph.add_edge(sid, row["id"], "part-of")
            nsg = ((subnet.get("properties") or {}).get("networkSecurityGroup") or {}).get("id")
            if nsg:
                graph.add_edge(sid, str(nsg), "nsg")
        for remote in _ids(row.get("peerings"), ("properties", "remoteVirtualNetwork", "id")):
            graph.add_edge(row["id"], remote, "peered-with")


def add_containers(graph: Graph, rows: list[dict[str, Any]]) -> None:
    for row in rows:
        if row.get("environment") and row["type"] in ("microsoft.app/containerapps", "microsoft.app/jobs"):
            graph.add_edge(row["id"], row["environment"], "hosted-on")
        if row.get("infrastructureSubnet"):
            graph.add_edge(row["id"], row["infrastructureSubnet"], "in-subnet")
        for subnet in _ids(row.get("pools"), ("vnetSubnetID",)):
            graph.add_edge(row["id"], subnet, "in-subnet")


def add_sql(graph: Graph, rows: list[dict[str, Any]]) -> None:
    for row in rows:
        graph.add_edge(row["id"], parent_id(row["id"]), "hosted-on")
        if row.get("elasticPool"):
            graph.add_edge(row["id"], row["elasticPool"], "hosted-on")


def add_monitoring(graph: Graph, rows: list[dict[str, Any]]) -> None:
    for row in rows:
        if row.get("workspace"):
            graph.add_edge(row["id"], row["workspace"], "telemetry")


def add_ingress(graph: Graph, rows: list[dict[str, Any]], resolver: Resolver, nic_vm: dict[str, str]) -> None:
    def route(source: str, address: str) -> None:
        address = (address or "").strip().lower()
        target = resolver.host(address)
        if not target and address and not _is_ip(address):
            target = f"external:{address}"
            graph.node(target, address, "external")
        if target:
            graph.add_edge(source, target, "routes-to", {"address": address})

    for row in rows:
        source = row["id"]
        if row.get("type") == "microsoft.network/applicationgateways":
            for pool in row.get("pools") or []:
                props = (pool or {}).get("properties") or {} if isinstance(pool, dict) else {}
                for address in props.get("backendAddresses") or []:
                    route(source, (address or {}).get("fqdn") or (address or {}).get("ipAddress") or "")
                for config in _ids(props.get("backendIPConfigurations"), ("id",)):
                    nic = _strip_child(config, "/ipconfigurations/")
                    graph.add_edge(source, nic_vm.get(nic, nic), "routes-to")
            for subnet in _ids(row.get("gatewaySubnets"), ("properties", "subnet", "id")):
                graph.add_edge(source, subnet, "in-subnet")
            for pip in _ids(row.get("frontends"), ("properties", "publicIPAddress", "id")):
                graph.add_edge(source, pip, "public-ip")
        elif row.get("type") == "microsoft.network/frontdoors":
            for pool in row.get("backendPools") or []:
                for backend in (((pool or {}).get("properties") or {}).get("backends") or []) if isinstance(pool, dict) else []:
                    route(source, (backend or {}).get("address") or "")
        else:  # Classic CDN endpoint origins.
            profile = parent_id(source)
            for origin in row.get("origins") or []:
                route(profile or source, (((origin or {}).get("properties") or {}).get("hostName")) or "" if isinstance(origin, dict) else "")


async def add_front_door_origins(arm: ArmClient, graph: Graph, profiles: list[str], resolver: Resolver) -> None:
    """Azure Front Door Standard/Premium origins aren't in Resource Graph, so read them from ARM (bounded)."""
    for profile in profiles[:MAX_FRONT_DOOR_PROFILES]:
        groups = await arm.get(f"{profile}/originGroups", FRONT_DOOR_API)
        for group in (groups.get("value") or [])[:20]:
            origins = await arm.get(f"{group['id']}/origins", FRONT_DOOR_API)
            for origin in origins.get("value") or []:
                host = str(((origin.get("properties") or {}).get("hostName")) or "").lower()
                target = resolver.host(host)
                if not target and host and not _is_ip(host):
                    target = f"external:{host}"
                    graph.node(target, host, "external")
                if target:
                    graph.add_edge(profile, target, "routes-to", {"address": host})


async def lookup_role_names(arm: ArmClient, roles: set[str]) -> dict[str, str]:
    """Names of roles that aren't in ROLE_NAMES (role definitions aren't in Resource Graph); Reader can read them."""
    unknown = sorted(r for r in roles if r and r not in ROLE_NAMES)[:MAX_ROLE_LOOKUPS]
    results = await asyncio.gather(
        *(arm.get(f"/providers/Microsoft.Authorization/roleDefinitions/{role}", ROLE_DEFINITION_API) for role in unknown),
        return_exceptions=True)
    return {role: str((r.get("properties") or {}).get("roleName") or role)
            for role, r in zip(unknown, results) if isinstance(r, dict)}


def add_identity(graph: Graph, identities: list[dict[str, Any]], user_identities: list[dict[str, Any]],
                 assignments: list[dict[str, Any]], role_names: dict[str, str] | None = None) -> None:
    """resource -> scope edges for role assignments held by the resource's system- or user-assigned identity."""
    role_names = {**ROLE_NAMES, **(role_names or {})}
    uai_principal = {row["id"]: row.get("principalId") for row in user_identities if row.get("principalId")}
    uai_name = {row["id"]: row["id"].rsplit("/", 1)[-1] for row in user_identities}
    holders: dict[str, list[tuple[str, str]]] = defaultdict(list)  # principal -> [(resource, via)]
    for row in identities:
        if row.get("principalId"):
            holders[row["principalId"]].append((row["id"], "system-assigned identity"))
        for uai in row.get("assigned") or []:
            uai = str(uai).lower()
            if principal := uai_principal.get(uai):
                holders[principal].append((row["id"], f"user-assigned identity {uai_name.get(uai, '')}".strip()))
    for row in assignments:
        scope = row.get("scope") or ""
        for resource, via in holders.get(row.get("principalId") or "", []):
            # Scopes below a resource (for example a blob container) count as the resource itself.
            target = scope
            for marker in ("/blobservices/", "/queueservices/", "/tableservices/", "/fileservices/", "/secrets/", "/keys/"):
                target = _strip_child(target, marker)
            if target == resource or resource.startswith(target + "/"):
                continue
            edge = graph.add_edge(resource, target, "rbac-access")
            if edge is not None:
                roles = set(edge.evidence.get("roles", []))
                roles.add(role_names.get(row.get("role") or "", row.get("role") or ""))
                edge.evidence["roles"] = sorted(roles)[:5]
                edge.evidence["role"] = ", ".join(edge.evidence["roles"])
                edge.evidence["via"] = via


# ---------- Observed calls ----------


def _rows(response: dict[str, Any]) -> list[dict[str, Any]]:
    """Rows of the first table in a Log Analytics or Application Insights query response (either casing)."""
    tables = response.get("tables") or response.get("Tables") or []
    if not tables:
        return []
    table = tables[0]
    columns = [c.get("name") or c.get("ColumnName") for c in table.get("columns") or table.get("Columns") or []]
    return [dict(zip(columns, row)) for row in table.get("rows") or table.get("Rows") or []]


def add_observed(graph: Graph, resolver: Resolver, component: str, rows: list[dict[str, Any]], external_budget: list[int]) -> int:
    """observed-call edges from summarized dependency rows; returns how many rows mapped to an edge."""
    totals: dict[tuple[str, str], dict[str, Any]] = {}
    for row in rows:
        target_text = str(row.get("target") or "")
        host = target_host(target_text)
        if not host:
            continue
        database = target_text.split(" | ", 1)[1].strip() if " | " in target_text else ""
        target = resolver.host(host, database)
        if not target:
            if _is_ip(host) or external_budget[0] <= 0:
                continue
            external_budget[0] -= 1
            target = f"external:{host}"
            graph.node(target, host, "external")
        caller = resolver.role(str(row.get("role") or "")) or row.get("component") or component
        if caller == target:
            continue
        item = totals.setdefault((caller, target), {"calls": 0, "failures": 0, "p95_ms": 0.0, "types": set(), "roles": set()})
        item["calls"] += int(row.get("calls") or 0)
        item["failures"] += int(row.get("failures") or 0)
        # Percentiles can't be combined; keep the worst one as a conservative summary.
        item["p95_ms"] = max(item["p95_ms"], float(row.get("p95_ms") or 0))
        item["types"].add(str(row.get("dependency_type") or ""))
        if row.get("role"):
            item["roles"].add(str(row["role"]))
    for (caller, target), item in totals.items():
        if not item["calls"]:
            continue
        evidence = {
            "calls": item["calls"], "failures": item["failures"], "failure_rate": round(item["failures"] / item["calls"], 4),
            "p95_ms": round(item["p95_ms"]), "dependency_type": ", ".join(sorted(t for t in item["types"] if t))[:60],
            "days": OBSERVED_DAYS, "component": component.rsplit("/", 1)[-1],
        }
        if item["roles"]:
            evidence["roles"] = sorted(item["roles"])[:5]
        graph.add_edge(caller, target, "observed-call", evidence)
    return len(totals)


async def collect_observed(arm: ArmClient, graph: Graph, resolver: Resolver, components: list[dict[str, Any]]) -> str:
    """Query Application Insights dependencies through the ARM proxy (the scan's token works; Reader is enough)."""
    if not components:
        return "no Application Insights components"
    by_workspace: dict[str, list[str]] = defaultdict(list)
    classic: list[str] = []
    for row in components:
        (by_workspace[row["workspace"]].append(row["id"]) if row.get("workspace") else classic.append(row["id"]))
    budget = [MAX_EXTERNAL_TARGETS]
    problems: list[str] = []
    mapped = 0

    async def workspace(ws: str, ids: list[str]) -> list[dict[str, Any]]:
        kql = WORKSPACE_KQL.format(days=OBSERVED_DAYS, limit=MAX_OBSERVED_ROWS, ids=", ".join(f"'{i}'" for i in ids))
        return _rows(await arm.post(f"{ws}/api/query", {"query": kql, "timespan": f"P{OBSERVED_DAYS}D"}, WORKSPACE_QUERY_API))

    async def component(cid: str) -> list[dict[str, Any]]:
        kql = COMPONENT_KQL.format(days=OBSERVED_DAYS, limit=MAX_OBSERVED_ROWS)
        return _rows(await arm.post(f"{cid}/api/query", {"query": kql, "timespan": f"P{OBSERVED_DAYS}D"}, COMPONENT_QUERY_API))

    workspaces = list(by_workspace.items())[:MAX_WORKSPACES]
    calls: list[tuple[str, str, Awaitable[list[dict[str, Any]]]]] = [(ws, ids[0], workspace(ws, ids)) for ws, ids in workspaces]
    calls += [(cid, cid, component(cid)) for cid in classic[:MAX_WORKSPACES]]
    results = await asyncio.gather(*(c for _, _, c in calls), return_exceptions=True)
    for (where, first_component, _), result in zip(calls, results):
        name = where.rsplit("/", 1)[-1]
        if isinstance(result, BaseException):
            status = result.status_code if isinstance(result, ArmError) else ""
            reason = "no access (needs Reader or Log Analytics Reader)" if status in (401, 403) else str(result)[:120]
            problems.append(f"{name}: {reason}")
            continue
        mapped += add_observed(graph, resolver, first_component, result, budget)
    skipped = max(len(by_workspace) - MAX_WORKSPACES, 0) + max(len(classic) - MAX_WORKSPACES, 0)
    note = f"{mapped} observed caller-dependency pairs from {len(components)} Application Insights component(s) over {OBSERVED_DAYS} days"
    if problems:
        note += f"; couldn't query {len(problems)}: {'; '.join(problems)[:300]}"
    if skipped:
        note += f"; skipped {skipped} beyond the {MAX_WORKSPACES}-workspace limit"
    return note


# ---------- Collector ----------


def _node_props(row: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in row.items() if k not in ("id", "name", "type", "location") and v not in (None, "", [], {})}


async def collect(arm: ArmClient, subscription_ids: list[str], locations: dict[str, str], regions: set[str] | None = None,
                  observed: bool = True, resource_types: Iterable[str] | None = None) -> TopologyOutput:
    """Build, scope, and analyze the dependency graph. `locations` is the inventory (lowercase ID -> region); with
    `resource_types` (the inventory's types), queries for edge families with no resources of their types are skipped."""
    regions = regions or set()
    graph = Graph()
    failures: list[str] = []

    async def query(name: str, kql: str) -> list[dict[str, Any]]:
        try:
            rows = await arm.resource_graph(kql, subscription_ids, max_rows=MAX_ROWS)
        except Exception as exc:  # One family failing shouldn't lose the rest of the graph.
            logger.warning("topology query %s failed: %s", name, exc)
            failures.append(f"{name}: {str(exc)[:120]}")
            return []
        key = "principalId" if name == "role assignments" else "id"
        return [row for row in rows if isinstance(row, dict) and row.get(key)]

    present = {t.lower() for t in resource_types} if resource_types is not None else None

    def needed(types: tuple[str, ...] | None) -> bool:
        return present is None or types is None or any(t in present for t in types)

    node_types = tuple(t for t in NODE_TYPES if present is None or t in present)
    families = (
        ("nodes", nodes_query(node_types), node_types or ("none",)),
        ("web", WEB_QUERY, ("microsoft.web/sites",)),
        ("private endpoints", PRIVATE_ENDPOINT_QUERY, ("microsoft.network/privateendpoints",)),
        ("network interfaces", NIC_QUERY, ("microsoft.network/networkinterfaces",)),
        ("virtual machines", VM_QUERY, ("microsoft.compute/virtualmachines",)),
        ("virtual networks", VNET_QUERY, ("microsoft.network/virtualnetworks",)),
        ("containers", CONTAINER_QUERY, ("microsoft.containerservice/managedclusters", "microsoft.app/containerapps", "microsoft.app/jobs",
                                         "microsoft.app/managedenvironments")),
        ("sql", SQL_QUERY, ("microsoft.sql/servers/databases",)),
        ("monitoring", MONITORING_QUERY, ("microsoft.insights/components",)),
        ("ingress", INGRESS_QUERY, ("microsoft.network/applicationgateways", "microsoft.network/frontdoors", "microsoft.cdn/profiles/endpoints")),
        ("front door", FRONT_DOOR_PROFILES_QUERY, ("microsoft.cdn/profiles",)),
        ("identities", IDENTITY_QUERY, None),
        ("user identities", USER_IDENTITY_QUERY, ("microsoft.managedidentity/userassignedidentities",)),
        ("role assignments", ROLE_ASSIGNMENT_QUERY, None),
    )

    async def skipped() -> list[dict[str, Any]]:
        return []

    (nodes, web, pes, nics, vms, vnets, containers, sql, monitoring, ingress, profiles, identities, uais, assignments) = await asyncio.gather(
        *(query(name, kql) if needed(types) and present != set() else skipped() for name, kql, types in families))

    for row in nodes:
        node = graph.node(row["id"], str(row.get("name") or ""), str(row.get("type") or ""), str(row.get("location") or ""))
        node.props = _node_props(row)
    nic_ips: dict[str, str] = {}
    add_web(graph, web)
    add_private_endpoints(graph, pes)
    nic_vm = add_nics(graph, nics, nic_ips)
    add_vms(graph, vms)
    add_vnets(graph, vnets)
    add_containers(graph, containers)
    add_sql(graph, sql)
    add_monitoring(graph, monitoring)
    resolver = Resolver(graph.nodes, nic_ips)
    add_ingress(graph, ingress, resolver, nic_vm)
    if profiles:
        try:
            await add_front_door_origins(arm, graph, [row["id"] for row in profiles], resolver)
        except ArmError as exc:
            failures.append(f"front door origins: {str(exc)[:120]}")
    principals = {row.get("principalId") for row in (*identities, *uais) if row.get("principalId")}
    held = {str(row.get("role") or "") for row in assignments if row.get("principalId") in principals}
    role_names = await lookup_role_names(arm, held) if held else {}
    add_identity(graph, identities, uais, assignments, role_names)
    observed_note = ""
    if observed:
        try:
            observed_note = await collect_observed(arm, graph, resolver, monitoring)
        except Exception as exc:
            logger.warning("observed dependencies failed: %s", exc)
            failures.append(f"application insights: {str(exc)[:120]}")

    for rid, node in graph.nodes.items():
        node.location = node.location or locations.get(rid, "") or locations.get(parent_id(rid), "")
    listed = {str(row["id"]) for row in nodes}

    def in_scope(node: Node) -> bool:
        if node.type == "external":
            return False
        known = node.id in locations or parent_id(node.id) in locations or node.id in listed
        return known and in_regions(node.location, regions)

    graph.prune(in_scope)
    findings = analyze(graph)
    observed_note = observed_note[:1].upper() + observed_note[1:]
    if observed_note:
        graph.notes.append(observed_note + ".")
    if failures:
        graph.notes.append(f"Some dependency queries failed: {'; '.join(failures)[:400]}")
    stored = to_stored(graph)
    kinds = defaultdict(int)
    for edge in graph.edges.values():
        kinds[edge.kind] += 1
    notes = f"{len(graph.nodes)} resources and {len(graph.edges)} dependencies"
    if kinds:
        notes += f" ({', '.join(f'{n} {k}' for k, n in sorted(kinds.items(), key=lambda kv: -kv[1]))})"
    notes += "." + (f" {observed_note}." if observed_note else "")
    if failures:
        notes += f" Failed: {'; '.join(failures)[:300]}"
    return TopologyOutput(findings, notes[:1000], stored=stored)
