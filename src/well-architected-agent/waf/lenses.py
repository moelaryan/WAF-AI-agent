"""Workload lenses modelled on the Azure Well-Architected workload guidance.

A lens narrows a review to the resource types a workload guide covers and weights the pillars it emphasizes.
IaC reviews run the full rule set (PSRule Azure.Default or every Trivy Azure check) and keep the results on
the lens's resource types; live recommendations are filtered the same way. Pillar weights multiply the
user's goal weights, and every weighted recommendation says so in its "why" reasons.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .models import PILLAR_ORDER, Pillar

LENS_BASELINE_PREFIX = "Lens."


@dataclass(frozen=True)
class Lens:
    id: str
    name: str
    description: str
    guidance_url: str
    # Lowercase ARM type prefixes ("microsoft.web" or "microsoft.network/privateendpoints"); empty means all types.
    resource_types: tuple[str, ...] = ()
    # Terraform azurerm resource type prefixes, matched the same way for Trivy results.
    terraform_types: tuple[str, ...] = ()
    # PSRule for Azure rule-name prefixes that belong to the lens even when the target type isn't listed.
    rule_prefixes: tuple[str, ...] = ()
    pillar_weights: dict[Pillar, float] = field(default_factory=dict)

    @property
    def baseline(self) -> str:
        return f"{LENS_BASELINE_PREFIX}{self.id}"

    @property
    def all_types(self) -> bool:
        return not (self.resource_types or self.terraform_types or self.rule_prefixes)

    def matches(self, resource_type: str, rule: str = "") -> bool:
        """Whether a finding or IaC result on this resource type (ARM or Terraform) or from this rule is in scope."""
        if self.all_types:
            return True
        kind = (resource_type or "").lower()
        if kind and any(kind == prefix or kind.startswith(prefix + "/") for prefix in self.resource_types):
            return True
        if kind and any(kind.startswith(prefix) for prefix in self.terraform_types):
            return True
        return bool(rule) and any(rule.startswith(prefix) for prefix in self.rule_prefixes)

    def weight(self, pillar: Pillar) -> float:
        return self.pillar_weights.get(pillar, 1.0)

    def reason(self, pillar: Pillar) -> str | None:
        weight = self.weight(pillar)
        return None if weight == 1.0 else f"{self.name} lens: {pillar.value} weighted x{weight:g}"

    def describe(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "baseline": self.baseline,
            "name": self.name,
            "description": self.description,
            "guidance_url": self.guidance_url,
            "resource_types": list(self.resource_types) or "all",
            "pillar_weights": {p.value: self.pillar_weights[p] for p in PILLAR_ORDER if p in self.pillar_weights},
        }


_MONITORING = ("microsoft.insights", "microsoft.operationalinsights")
_MONITORING_TF = ("azurerm_application_insights", "azurerm_log_analytics_", "azurerm_monitor_")

LENSES: tuple[Lens, ...] = (
    Lens(
        id="ai",
        name="AI workloads",
        description="Azure OpenAI, AI Services and Foundry, Azure Machine Learning, and Azure AI Search, plus the "
                    "Key Vault, storage, container registry, private networking, and monitoring they depend on.",
        guidance_url="https://learn.microsoft.com/azure/well-architected/ai/get-started",
        resource_types=(
            "microsoft.cognitiveservices", "microsoft.machinelearningservices", "microsoft.search",
            "microsoft.keyvault", "microsoft.storage", "microsoft.containerregistry",
            "microsoft.network/privateendpoints", "microsoft.network/privatednszones", "microsoft.network/virtualnetworks",
            "microsoft.network/networksecuritygroups", *_MONITORING,
        ),
        terraform_types=(
            "azurerm_cognitive_", "azurerm_ai_", "azurerm_machine_learning_", "azurerm_search_",
            "azurerm_key_vault", "azurerm_storage_", "azurerm_container_registry",
            "azurerm_private_endpoint", "azurerm_private_dns_", "azurerm_virtual_network", "azurerm_subnet",
            "azurerm_network_security_", *_MONITORING_TF,
        ),
        rule_prefixes=("Azure.AI.", "Azure.Cognitive.", "Azure.ML.", "Azure.Search.", "Azure.KeyVault.", "Azure.ACR."),
        pillar_weights={Pillar.SECURITY: 1.25, Pillar.OPERATIONAL_EXCELLENCE: 1.1},
    ),
    Lens(
        id="mission_critical",
        name="Mission-critical",
        description="Reliability-first review of every resource: zone redundancy, multi-region deployment, health "
                    "probes, autoscale, and backups, with operational excellence close behind.",
        guidance_url="https://learn.microsoft.com/azure/well-architected/mission-critical/mission-critical-overview",
        pillar_weights={Pillar.RELIABILITY: 1.5, Pillar.OPERATIONAL_EXCELLENCE: 1.25},
    ),
    Lens(
        id="app_platform",
        name="App platform",
        description="App Service and Functions, App Service plans, Container Apps, AKS, API Management, Front Door, "
                    "and Application Gateway.",
        guidance_url="https://learn.microsoft.com/azure/well-architected/service-guides/",
        resource_types=(
            "microsoft.web", "microsoft.app", "microsoft.containerservice", "microsoft.containerinstance",
            "microsoft.containerregistry", "microsoft.apimanagement", "microsoft.cdn", "microsoft.network/frontdoors",
            "microsoft.network/frontdoorwebapplicationfirewallpolicies", "microsoft.network/applicationgateways",
            "microsoft.network/applicationgatewaywebapplicationfirewallpolicies",
        ),
        terraform_types=(
            "azurerm_app_service", "azurerm_service_plan", "azurerm_linux_web_app", "azurerm_windows_web_app",
            "azurerm_linux_function_app", "azurerm_windows_function_app", "azurerm_function_app", "azurerm_static_",
            "azurerm_container_app", "azurerm_container_group", "azurerm_container_registry", "azurerm_kubernetes_",
            "azurerm_api_management", "azurerm_frontdoor", "azurerm_cdn_", "azurerm_application_gateway",
            "azurerm_web_application_firewall_policy",
        ),
        rule_prefixes=("Azure.AppService.", "Azure.ASP.", "Azure.ContainerApp.", "Azure.AKS.", "Azure.ACR.", "Azure.APIM.",
                       "Azure.FrontDoor.", "Azure.FrontDoorWAF.", "Azure.CDN.", "Azure.AppGw.", "Azure.AppGwWAF."),
        pillar_weights={Pillar.PERFORMANCE: 1.25, Pillar.RELIABILITY: 1.1},
    ),
    Lens(
        id="data",
        name="Data platform",
        description="Azure SQL, Cosmos DB, Storage, PostgreSQL and MySQL flexible servers, Redis, and Data Factory, "
                    "Synapse, and Databricks.",
        guidance_url="https://learn.microsoft.com/azure/well-architected/service-guides/",
        resource_types=(
            "microsoft.sql", "microsoft.documentdb", "microsoft.storage", "microsoft.dbforpostgresql", "microsoft.dbformysql",
            "microsoft.cache", "microsoft.datafactory", "microsoft.synapse", "microsoft.databricks",
        ),
        terraform_types=(
            "azurerm_mssql_", "azurerm_sql_", "azurerm_cosmosdb_", "azurerm_storage_", "azurerm_postgresql_",
            "azurerm_mysql_", "azurerm_redis_", "azurerm_data_factory", "azurerm_synapse_", "azurerm_databricks_",
        ),
        rule_prefixes=("Azure.SQL.", "Azure.SQLMI.", "Azure.Cosmos.", "Azure.Storage.", "Azure.PostgreSQL.", "Azure.MySQL.",
                       "Azure.Redis.", "Azure.RedisEnterprise.", "Azure.ADF.", "Azure.Synapse.", "Azure.Databricks."),
        pillar_weights={Pillar.RELIABILITY: 1.25, Pillar.SECURITY: 1.25},
    ),
    Lens(
        id="saas",
        name="SaaS and multitenant",
        description="Every resource, weighted toward tenant isolation and identity (Security), cost per tenant, and "
                    "noisy-neighbour performance.",
        guidance_url="https://learn.microsoft.com/azure/well-architected/saas/",
        pillar_weights={Pillar.SECURITY: 1.25, Pillar.COST: 1.25, Pillar.PERFORMANCE: 1.25},
    ),
)
LENSES_BY_ID = {lens.id: lens for lens in LENSES}


def get_lens(value: str | Lens | None) -> Lens | None:
    """A lens by id ("ai") or IaC baseline id ("Lens.ai"), None for an empty value; unknown ids raise ValueError."""
    if value is None or isinstance(value, Lens):
        return value
    key = value.strip()
    if not key:
        return None
    key = key.removeprefix(LENS_BASELINE_PREFIX)
    lens = LENSES_BY_ID.get(key) or LENSES_BY_ID.get(key.lower().replace("-", "_"))
    if lens is None:
        raise ValueError(f"Unknown lens {value!r}. Use one of: {', '.join(LENSES_BY_ID)}.")
    return lens


def lens_for_baseline(baseline: str) -> Lens | None:
    """The lens an IaC rule set id encodes, or None for the pillar and benchmark rule sets."""
    if not baseline.startswith(LENS_BASELINE_PREFIX):
        return None
    return LENSES_BY_ID.get(baseline.removeprefix(LENS_BASELINE_PREFIX))


def list_lenses() -> list[dict[str, Any]]:
    return [lens.describe() for lens in LENSES]
