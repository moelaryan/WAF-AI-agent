"""Architecture-level themes and their cross-pillar trade-offs.

Findings are assigned to the first theme whose pattern matches the title. Effects describe how
acting on a theme typically moves each pillar: +1 improves it, -1 costs or risks it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .models import Finding, Pillar

R, S, C, O, P = Pillar.RELIABILITY, Pillar.SECURITY, Pillar.COST, Pillar.OPERATIONAL_EXCELLENCE, Pillar.PERFORMANCE


@dataclass(frozen=True)
class Theme:
    id: str
    name: str
    pattern: str
    effort: str
    effects: dict[Pillar, int]
    tradeoff: str
    regex: re.Pattern = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "regex", re.compile(self.pattern, re.IGNORECASE))


THEMES: tuple[Theme, ...] = (
    Theme("dependencies", "Dependencies and failure modes",
          r"single point of failure|blast radius|cross-region dependenc|dependency calls are",
          "Medium", {R: 1, P: 1, C: -1},
          "Removing a shared single point of failure means extra instances, zone-redundant tiers, or a second copy of the "
          "dependency, which cost more; co-locating workloads and data can mean moving resources between regions."),
    Theme("idle-resources", "Idle and unused resources",
          r"no connections|not connected|unattached|not attached|not associated|has no apps|not deallocated|\bidle\b|unused|orphan",
          "Low", {C: 1, R: -1},
          "Confirm the resource isn't a standby, disaster recovery, or seasonal asset before deleting it; deleting disks and IP addresses can't be undone."),
    Theme("commitment-discounts", "Commitment discounts",
          r"reserved instance|reservation|savings plan|hybrid benefit",
          "Low", {C: 1, O: -1},
          "One- or three-year commitments lower the rate but reduce flexibility to resize, move regions, or decommission."),
    Theme("lifecycle", "Retirements and platform upgrades",
          r"retire|deprecat|classic alerts|legacy|latest series|series virtual machines|series vm|general-purpose v1|v2 storage|basic sku|deployment environment|latest drs|upgrade from|migrate to virtual network flow logs",
          "Medium", {O: 1, R: 1, S: 1},
          "Upgrades can require redeployment, maintenance windows, or code changes, and newer SKUs can change the price."),
    Theme("self-healing", "Health probes and self-healing",
          r"health check|health monitoring|auto heal|automatic repair|connection draining|server errors",
          "Low", {R: 1, O: 1},
          "Health probes need a meaningful endpoint; badly tuned probes can cause unnecessary restarts."),
    Theme("patching-maintenance", "Patching, hardening, and maintenance",
          r"^update \S+$|vulnerab|\bcve\b|guest configuration|endpoint protection|antimalware|trusted launch|secure boot|maintenance|nic driver",
          "Medium", {S: 1, R: -1, O: -1},
          "Patches and maintenance changes can require restarts; schedule them in maintenance windows and roll out gradually."),
    Theme("identity-access", "Identity and access",
          r"identit|permission|privileged|\broles?\b|role-based|principal|entra|azure ad|authentication|key access|local auth|managed identity|rbac",
          "Medium", {S: 1, O: -1},
          "Tighter access can break automation that relies on broad roles or keys; test service principals and pipelines first."),
    Theme("encryption", "Encryption and secrets",
          r"encrypt|customer-managed key|secrets? should have|certificate|\btls\b|https",
          "Medium", {S: 1, C: -1, O: -1},
          "Customer-managed keys and encryption at host add key-management work, and some options need specific SKUs or cost more."),
    Theme("dns-failover", "DNS and traffic failover",
          r"time-to-live|\bttl\b|\brtos?\b|traffic manager|failover",
          "Low", {R: 1, C: -1},
          "Lower DNS TTLs and faster health probes shorten failover, but increase DNS query volume, which Traffic Manager bills per million queries."),
    Theme("backup-dr", "Backup and disaster recovery",
          r"backup|soft delete|purge protection|deletion protection|restore|disaster|recovery|read replica|site recovery",
          "Low", {R: 1, C: -1},
          "Backups, replicas, and longer retention add storage and compute cost."),
    Theme("zone-resilience", "Zone and region redundancy",
          r"zone|zonal|\bzrs\b|geo-?replication|redundan|replica|active-active|cross region|instance count|scale sets? flex|resilient and balanced|availability",
          "High", {R: 1, C: -1},
          "Zone- and geo-redundant SKUs and extra instances increase cost; some resources must be redeployed or migrated, and cross-zone traffic adds slight latency."),
    Theme("monitoring", "Monitoring, diagnostics, and alerting",
          r"monitor|diagnostic|insights|alert|flow log|network watcher|service health|log analytics",
          "Low", {O: 1, R: 1, S: 1, C: -1},
          "Diagnostic and flow logs add Log Analytics ingestion and retention cost; route only the categories you need."),
    Theme("network-exposure", "Network exposure and segmentation",
          r"private link|private endpoint|network access|public access|firewall|network ports|ip forwarding|ddos|internet|unrestricted|virtual network rules|network security group",
          "Medium", {S: 1, C: -1, O: -1},
          "Private endpoints, firewalls, and DDoS protection add cost and DNS or routing complexity; restricting access can break existing clients."),
    Theme("scalability", "Scalability and performance tiers",
          r"autoscale|auto-grow|accelerated networking|accelnet|nat gateway|snat|\bhdd\b|\bssd\b|premium|\btier\b|\bsku\b|right-?size|underutiliz|overutiliz|resize|throttl|response time",
          "Medium", {P: 1, R: 1, C: -1},
          "Higher tiers, premium disks, and extra capacity improve performance and headroom but cost more; validate with utilization data."),
)
FALLBACK = Theme("configuration", "Configuration and governance", r"$^", "Medium", {}, "Configuration changes are usually low risk; test in a non-production environment first.")
THEMES_BY_ID = {theme.id: theme for theme in (*THEMES, FALLBACK)}

_EFFORT_FROM_DEFENDER = {"low": "Low", "moderate": "Medium", "medium": "Medium", "high": "High"}


def theme_for(finding: Finding) -> Theme:
    return next((theme for theme in THEMES if theme.regex.search(finding.title)), FALLBACK)


def effects_for(finding: Finding, theme: Theme) -> dict[Pillar, int]:
    """Pillar effects of acting on the finding; the finding's own pillar always improves."""
    effects = dict(theme.effects)
    if theme.id == "scalability" and finding.pillar == Pillar.COST:
        effects = {C: 1, P: -1}  # Downsizing saves money at the expense of headroom.
    effects[finding.pillar] = 1
    return effects


def effort_for(finding: Finding, theme: Theme) -> tuple[str, str]:
    """Return (effort, basis). Defender's own implementation effort wins over the theme default."""
    reported = _EFFORT_FROM_DEFENDER.get(str(finding.evidence.get("implementation_effort", "")).lower())
    if reported:
        return reported, "Microsoft Defender for Cloud"
    return theme.effort, "typical effort for this kind of change (estimate)"
