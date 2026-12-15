"""File-based storage for scans and the agent profile.

On Foundry hosted agents, $HOME is persisted per session, so scans and profile edits survive idle
periods within a conversation. A profile.json deployed next to main.py seeds new sessions. A shared
store (Cosmos DB) for the dashboard comes in a later milestone.
"""

from __future__ import annotations

import os
from pathlib import Path

from .models import ScanResult
from .profile import Profile

KEEP_SCANS = 5
BUNDLED_PROFILE = Path(__file__).resolve().parent.parent / "profile.json"


def data_dir() -> Path:
    return Path(os.environ.get("WAF_DATA_DIR") or Path.home() / ".waf")


def save_scan(scan: ScanResult, directory: Path | None = None) -> Path:
    scans = (directory or data_dir()) / "scans"
    scans.mkdir(parents=True, exist_ok=True)
    path = scans / f"{scan.scan_id}.json"
    payload = scan.model_dump_json()
    path.write_text(payload, encoding="utf-8")
    (scans / "latest.json").write_text(payload, encoding="utf-8")
    for old in sorted(scans.glob("scan-*.json"))[:-KEEP_SCANS]:
        old.unlink(missing_ok=True)
    return path


def load_latest(directory: Path | None = None) -> ScanResult | None:
    path = (directory or data_dir()) / "scans" / "latest.json"
    if not path.exists():
        return None
    return ScanResult.model_validate_json(path.read_text(encoding="utf-8"))


def save_profile(profile: Profile, directory: Path | None = None) -> Path:
    path = (directory or data_dir()) / "profile.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(profile.model_dump_json(indent=2), encoding="utf-8")
    return path


def load_profile(directory: Path | None = None, bundled: Path | None = None) -> Profile:
    """Session profile first, then the profile deployed with the agent, then defaults."""
    for path in ((directory or data_dir()) / "profile.json", bundled or BUNDLED_PROFILE):
        if path.exists():
            return Profile.model_validate_json(path.read_text(encoding="utf-8"))
    return Profile()
