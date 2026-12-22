"""Agent profile: business goals per pillar and application definitions used to prioritize findings."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, Field, field_validator, model_validator

from .models import Pillar


class Priority(str, Enum):
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    OFF = "Off"


class Criticality(str, Enum):
    MISSION_CRITICAL = "Mission-critical"
    BUSINESS_CRITICAL = "Business-critical"
    STANDARD = "Standard"
    NON_PRODUCTION = "Non-production"


PRIORITY_WEIGHT = {Priority.HIGH: 3.0, Priority.MEDIUM: 2.0, Priority.LOW: 1.0, Priority.OFF: 0.0}
CRITICALITY_WEIGHT = {
    Criticality.MISSION_CRITICAL: 2.0,
    Criticality.BUSINESS_CRITICAL: 1.5,
    Criticality.STANDARD: 1.0,
    Criticality.NON_PRODUCTION: 0.6,
}


_GUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_REGION = re.compile(r"^[a-z0-9]{2,40}$")
_MANAGEMENT_GROUP = re.compile(r"^[A-Za-z0-9\-_.()]{1,90}$")


def _subscriptions(values: list[str]) -> list[str]:
    ids = list(dict.fromkeys(value.strip().lower() for value in values if value.strip()))
    if invalid := [value for value in ids if not _GUID.match(value)]:
        raise ValueError(f"Not subscription IDs: {invalid}")
    return ids


def _regions(values: list[str]) -> list[str]:
    regions = list(dict.fromkeys(value.strip().lower().replace(" ", "") for value in values if value.strip()))
    if invalid := [value for value in regions if not _REGION.match(value)]:
        raise ValueError(f"Not region names (use names like eastus2): {invalid}")
    return regions


def _management_groups(values: list[str]) -> list[str]:
    seen: dict[str, str] = {}
    for value in (v.strip() for v in values):
        if value:
            seen.setdefault(value.lower(), value)
    if invalid := [value for value in seen.values() if not _MANAGEMENT_GROUP.match(value)]:
        raise ValueError(f"Not management group IDs (letters, digits, - _ . ( ), up to 90 characters): {invalid}")
    return list(seen.values())


class ScanScope(BaseModel):
    """What scans cover: subscriptions plus every subscription under the management groups. With neither,
    scans use the deployment default (WAF_SUBSCRIPTION_IDS)."""

    subscription_ids: list[str] = Field(default_factory=list, max_length=100)
    management_group_ids: list[str] = Field(default_factory=list, max_length=20)
    regions: list[str] = Field(default_factory=list, max_length=60)

    _check_subscriptions = field_validator("subscription_ids")(classmethod(lambda cls, v: _subscriptions(v)))
    _check_management_groups = field_validator("management_group_ids")(classmethod(lambda cls, v: _management_groups(v)))
    _check_regions = field_validator("regions")(classmethod(lambda cls, v: _regions(v)))


class PillarGoal(BaseModel):
    priority: Priority = Priority.MEDIUM
    objective: str = Field(default="", max_length=500)


class Application(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    description: str = Field(default="", max_length=500)
    criticality: Criticality = Criticality.STANDARD
    resource_groups: list[str] = Field(default_factory=list)
    # Tag key -> value; '*' matches any value. A resource matches if it or its resource group carries the tag.
    tags: dict[str, str] = Field(default_factory=dict)
    # Whole subscriptions that belong to the application.
    subscriptions: list[str] = Field(default_factory=list)
    # Optional filters that narrow the scope above (or, alone, select every resource in them).
    regions: list[str] = Field(default_factory=list)
    resource_types: list[str] = Field(default_factory=list)

    @field_validator("resource_groups")
    @classmethod
    def _dedupe_groups(cls, groups: list[str]) -> list[str]:
        return list(dict.fromkeys(group.strip() for group in groups if group.strip()))

    _check_subscriptions = field_validator("subscriptions")(classmethod(lambda cls, v: _subscriptions(v)))
    _check_regions = field_validator("regions")(classmethod(lambda cls, v: _regions(v)))

    @field_validator("resource_types")
    @classmethod
    def _types(cls, types: list[str]) -> list[str]:
        cleaned = list(dict.fromkeys(t.strip().lower() for t in types if t.strip()))
        if invalid := [t for t in cleaned if not re.match(r"^[a-z0-9.]+(/[a-z0-9]+)+$", t)]:
            raise ValueError(f"Not ARM resource types (e.g. microsoft.web/sites): {invalid}")
        return cleaned

    @model_validator(mode="after")
    def _has_scope(self) -> "Application":
        if not (self.resource_groups or self.tags or self.subscriptions or self.regions or self.resource_types):
            raise ValueError("An application needs at least one of resource groups, tags, subscriptions, regions, or resource types.")
        return self


class Profile(BaseModel):
    goals: dict[Pillar, PillarGoal] = Field(default_factory=lambda: {pillar: PillarGoal() for pillar in Pillar})
    cost_reduction_target_percent: float | None = Field(default=None, ge=0, le=100)
    applications: list[Application] = Field(default_factory=list)
    scope: ScanScope = Field(default_factory=ScanScope)
    updated_at: datetime | None = None

    @field_validator("goals")
    @classmethod
    def _all_pillars(cls, goals: dict[Pillar, PillarGoal]) -> dict[Pillar, PillarGoal]:
        return {pillar: goals.get(pillar, PillarGoal()) for pillar in Pillar}

    def goal(self, pillar: Pillar) -> PillarGoal:
        return self.goals[pillar]

    def active_pillars(self) -> list[Pillar]:
        return [pillar for pillar in Pillar if self.goals[pillar].priority != Priority.OFF]

    def application(self, name: str) -> Application | None:
        return next((app for app in self.applications if app.name.lower() == name.strip().lower()), None)

    def is_default(self) -> bool:
        return self == Profile(updated_at=self.updated_at)

    def touch(self) -> "Profile":
        self.updated_at = datetime.now(timezone.utc)
        return self

    def describe(self) -> dict:
        return {
            "goals": {
                pillar.value: {"priority": goal.priority.value, **({"objective": goal.objective} if goal.objective else {})}
                for pillar, goal in self.goals.items()
            },
            "cost_reduction_target_percent": self.cost_reduction_target_percent,
            "applications": [app.model_dump(mode="json", exclude_defaults=True) for app in self.applications],
            "scan_scope": {
                "subscription_ids": self.scope.subscription_ids
                or ("none" if self.scope.management_group_ids else "deployment default"),
                **({"management_group_ids": self.scope.management_group_ids} if self.scope.management_group_ids else {}),
                "regions": self.scope.regions or "all",
            },
            "is_default": self.is_default(),
        }
