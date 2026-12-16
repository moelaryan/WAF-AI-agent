"""Status tracking for findings: in progress, fixed, accepted risk, dismissed, and resolved.

Status is stored per finding ID (stable across scans). Each new scan reconciles it: a finding marked Fixed
that's gone becomes Resolved, one that's still there reopens, and a resolved finding that comes back
reopens. Accepted-risk and dismissed findings are left out of rankings until their review date passes.
"""

from __future__ import annotations

from datetime import date, datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field

from .collectors.inventory import in_regions
from .models import Finding, ScanResult

MAX_HISTORY = 20


class Status(str, Enum):
    OPEN = "Open"
    IN_PROGRESS = "In progress"
    FIXED = "Fixed"
    ACCEPTED_RISK = "Accepted risk"
    DISMISSED = "Dismissed"
    RESOLVED = "Resolved"


# Statuses a user (or the agent on the user's behalf) can set; Resolved is set only by a scan.
SETTABLE = (Status.OPEN, Status.IN_PROGRESS, Status.FIXED, Status.ACCEPTED_RISK, Status.DISMISSED)
SUPPRESSED = {Status.ACCEPTED_RISK, Status.DISMISSED, Status.RESOLVED}
NEEDS_REASON = {Status.ACCEPTED_RISK, Status.DISMISSED}


class TrackingRecord(BaseModel):
    finding_id: str
    status: Status
    note: str = Field(default="", max_length=500)
    review_by: date | None = None  # accepted risk: when to look at it again
    updated_at: datetime
    updated_by: str = ""
    # Snapshot so the record still reads well after the finding disappears.
    title: str = ""
    resource_name: str = ""
    resource_id: str = ""
    pillar: str = ""
    resolved_in_scan: str | None = None
    history: list[dict[str, Any]] = Field(default_factory=list)

    def effective_status(self, today: date | None = None) -> Status:
        """Accepted risk past its review date counts as open again."""
        if self.status == Status.ACCEPTED_RISK and self.review_by and self.review_by <= (today or date.today()):
            return Status.OPEN
        return self.status

    def change(self, status: Status, note: str, by: str, at: datetime | None = None) -> None:
        at = at or datetime.now(timezone.utc)
        self.history = [*self.history, {"status": self.status.value, "note": self.note, "at": self.updated_at.isoformat(), "by": self.updated_by}][-MAX_HISTORY:]
        self.status, self.note, self.updated_at, self.updated_by = status, note, at, by


def new_record(finding: Finding, status: Status, note: str, by: str, review_by: date | None = None) -> TrackingRecord:
    return TrackingRecord(
        finding_id=finding.id, status=status, note=note, review_by=review_by, updated_at=datetime.now(timezone.utc),
        updated_by=by, title=finding.title, resource_name=finding.resource_name, resource_id=finding.resource_id,
        pillar=finding.pillar.value,
    )


def set_status(
    records: dict[str, TrackingRecord],
    findings: list[Finding],
    status: Status,
    note: str = "",
    by: str = "",
    review_by: date | None = None,
) -> list[TrackingRecord]:
    """Apply a status to findings; returns the changed records. Raises ValueError for invalid requests."""
    if status not in SETTABLE:
        raise ValueError(f"Status must be one of {[s.value for s in SETTABLE]}.")
    note = (note or "").strip()[:500]
    if status in NEEDS_REASON and not note:
        raise ValueError(f"{status.value} needs a reason.")
    if review_by and status != Status.ACCEPTED_RISK:
        raise ValueError("A review date applies only to accepted risk.")
    changed = []
    for finding in findings:
        record = records.get(finding.id)
        if record is None:
            record = new_record(finding, status, note, by, review_by)
        else:
            record.change(status, note, by)
            record.review_by = review_by
            record.resolved_in_scan = None
        records[finding.id] = record
        changed.append(record)
    return changed


def _in_scope(record: TrackingRecord, scan: ScanResult) -> bool:
    """Only conclude a finding is gone if this scan covered its subscription and region."""
    rid = record.resource_id.lower()
    subscription = rid.split("/")[2] if rid.startswith("/subscriptions/") else ""
    if subscription and subscription not in {s.lower() for s in scan.subscription_ids}:
        return False
    return in_regions(scan.resource_locations.get(rid, ""), set(scan.regions)) if scan.regions else True


def reconcile(records: dict[str, TrackingRecord], scan: ScanResult) -> list[TrackingRecord]:
    """Update statuses from a new scan; returns the changed records."""
    present = {f.id for f in scan.findings}
    at = scan.completed_at
    by = f"scan {scan.scan_id}"
    changed = []
    for record in records.values():
        if record.finding_id in present:
            if record.status == Status.FIXED and record.updated_at < scan.started_at:
                record.change(Status.OPEN, f"Still detected by {scan.scan_id} after it was marked fixed.", by, at)
            elif record.status == Status.RESOLVED:
                record.change(Status.OPEN, f"Detected again by {scan.scan_id}.", by, at)
                record.resolved_in_scan = None
            else:
                continue
        elif record.status != Status.RESOLVED and _in_scope(record, scan):
            record.change(Status.RESOLVED, f"No longer detected by {scan.scan_id}.", by, at)
            record.resolved_in_scan = scan.scan_id
        else:
            continue
        changed.append(record)
    return changed


def visible_findings(scan: ScanResult, records: dict[str, TrackingRecord], include_suppressed: bool = False) -> ScanResult:
    """A copy of the scan without accepted-risk and dismissed findings (unless include_suppressed)."""
    if include_suppressed or not records:
        return scan
    today = date.today()
    keep = [f for f in scan.findings if (r := records.get(f.id)) is None or r.effective_status(today) not in SUPPRESSED]
    return scan if len(keep) == len(scan.findings) else scan.model_copy(update={"findings": keep})


def status_of(records: dict[str, TrackingRecord], finding_id: str, today: date | None = None) -> Status:
    record = records.get(finding_id)
    return record.effective_status(today) if record else Status.OPEN


def summarize(records: dict[str, TrackingRecord], scan: ScanResult | None = None) -> dict[str, Any]:
    """Counts by status, plus items whose accepted-risk review date has passed."""
    today = date.today()
    counts: dict[str, int] = {}
    for record in records.values():
        counts[record.status.value] = counts.get(record.status.value, 0) + 1
    due = [r.finding_id for r in records.values() if r.status == Status.ACCEPTED_RISK and r.review_by and r.review_by <= today]
    result: dict[str, Any] = {"by_status": counts, "review_due": due}
    if scan is not None:
        result["resolved_in_latest_scan"] = sum(1 for r in records.values() if r.resolved_in_scan == scan.scan_id)
    return result


def load_records(raw: dict[str, dict[str, Any]]) -> dict[str, TrackingRecord]:
    return {key: TrackingRecord.model_validate(value) for key, value in raw.items()}
