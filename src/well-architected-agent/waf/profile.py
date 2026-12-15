"""Agent profile: business goals per pillar and application definitions used to prioritize findings."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, Field, field_validator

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

    @field_validator("resource_groups")
    @classmethod
    def _dedupe_groups(cls, groups: list[str]) -> list[str]:
        return list(dict.fromkeys(group.strip() for group in groups if group.strip()))


class Profile(BaseModel):
    goals: dict[Pillar, PillarGoal] = Field(default_factory=lambda: {pillar: PillarGoal() for pillar in Pillar})
    cost_reduction_target_percent: float | None = Field(default=None, ge=0, le=100)
    applications: list[Application] = Field(default_factory=list)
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
            "is_default": self.is_default(),
        }
