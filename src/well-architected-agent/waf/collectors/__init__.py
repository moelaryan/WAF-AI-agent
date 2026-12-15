"""Collectors gather evidence from Azure and normalize it into findings."""

from __future__ import annotations

from dataclasses import dataclass, field

from ..models import Finding


@dataclass
class ScanContext:
    subscription_ids: list[str]
    resource_types: dict[str, int] = field(default_factory=dict)  # lowercase ARM type -> count


@dataclass
class CollectorOutput:
    findings: list[Finding]
    notes: str | None = None
