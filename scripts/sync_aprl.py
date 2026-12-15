"""Build the bundled APRL rule set from the Azure Proactive Resiliency Library v2.

APRL (https://github.com/Azure/Azure-Proactive-Resiliency-Library-v2) is published by
Microsoft under the MIT license. This script downloads a snapshot, keeps the active
recommendations that have a runnable Azure Resource Graph query, and writes:

  src/well-architected-agent/waf/rules/aprl_rules.json
  src/well-architected-agent/waf/rules/APRL-LICENSE.txt

Requires PyYAML (dev-only dependency): python -m pip install pyyaml
Usage: python scripts/sync_aprl.py [--ref main]
"""

from __future__ import annotations

import argparse
import io
import json
import sys
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

import yaml

REPO = "Azure/Azure-Proactive-Resiliency-Library-v2"
DEFAULT_OUTPUT_DIR = Path(__file__).resolve().parents[1] / "src" / "well-architected-agent" / "waf" / "rules"
USER_AGENT = "waf-agent-aprl-sync"


def _get(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.read()


def resolve_commit(ref: str) -> str:
    try:
        return json.loads(_get(f"https://api.github.com/repos/{REPO}/commits/{ref}"))["sha"]
    except Exception as exc:  # The GitHub API can be rate limited; fall back to the ref name.
        print(f"warning: could not resolve commit for {ref!r} ({exc}); using ref as-is", file=sys.stderr)
        return ref


def clean_query(raw: str) -> str:
    """Drop full-line comments and blank lines; return '' if nothing runnable remains."""
    code = [line.rstrip() for line in raw.splitlines() if line.strip() and not line.strip().startswith("//")]
    return "\n".join(code).strip()


def build_rules(archive: zipfile.ZipFile) -> tuple[list[dict], str]:
    names = set(archive.namelist())
    prefix = sorted(names)[0].split("/", 1)[0] + "/"
    license_text = archive.read(prefix + "LICENSE").decode("utf-8") if prefix + "LICENSE" in names else ""

    rules: list[dict] = []
    skipped = {"inactive": 0, "no_query": 0}
    for name in sorted(names):
        path = PurePosixPath(name)
        if path.name != "recommendations.yaml" or "/azure-resources/" not in name:
            continue
        for entry in yaml.safe_load(archive.read(name)) or []:
            guid = str(entry.get("aprlGuid") or "").strip()
            if not guid:
                continue
            if str(entry.get("recommendationMetadataState", "")).lower() != "active":
                skipped["inactive"] += 1
                continue
            kql_name = str(path.parent / "kql" / f"{guid}.kql")
            query = clean_query(archive.read(kql_name).decode("utf-8-sig")) if kql_name in names else ""
            if not query:
                skipped["no_query"] += 1
                continue
            links = entry.get("learnMoreLink") or []
            rules.append(
                {
                    "guid": guid,
                    "description": str(entry.get("description", "")).strip(),
                    "long_description": str(entry.get("longDescription", "")).strip(),
                    "potential_benefits": str(entry.get("potentialBenefits", "")).strip(),
                    "control": str(entry.get("recommendationControl", "")).strip(),
                    "impact": str(entry.get("recommendationImpact", "")).strip(),
                    "resource_type": str(entry.get("recommendationResourceType", "")).strip(),
                    "advisor_recommendation_type_id": entry.get("recommendationTypeId") or None,
                    "learn_more": [
                        {"name": link.get("name", ""), "url": link.get("url", "")} for link in links if isinstance(link, dict)
                    ],
                    "query": query,
                }
            )
    print(f"kept {len(rules)} rules; skipped {skipped['inactive']} inactive and {skipped['no_query']} without a runnable query")
    return rules, license_text


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--ref", default="main", help="APRL branch, tag, or commit (default: main)")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    args = parser.parse_args()

    commit = resolve_commit(args.ref)
    print(f"downloading {REPO}@{commit}")
    archive = zipfile.ZipFile(io.BytesIO(_get(f"https://codeload.github.com/{REPO}/zip/{commit}")))
    rules, license_text = build_rules(archive)

    args.output_dir.mkdir(parents=True, exist_ok=True)
    source = {
        "repository": f"https://github.com/{REPO}",
        "commit": commit,
        "license": "MIT",
        "synced_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    (args.output_dir / "aprl_rules.json").write_text(json.dumps({"source": source, "rules": rules}, indent=1) + "\n", encoding="utf-8")
    if license_text:
        notice = f"The rules in aprl_rules.json are derived from {source['repository']}\n(commit {commit}), licensed as follows:\n\n"
        (args.output_dir / "APRL-LICENSE.txt").write_text(notice + license_text, encoding="utf-8")
    print(f"wrote {args.output_dir / 'aprl_rules.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
