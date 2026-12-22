"""Run Well-Architected scans and manage the goal profile from the command line.

Usage (from src/well-architected-agent):
  python -m waf.cli scan [--subscription <id> ...]
  python -m waf.cli summary
  python -m waf.cli profile show
  python -m waf.cli profile push <profile.json>
  python -m waf.cli iac <folder | file.zip | main.bicep> [--baseline Azure.Pillar.Security]
Subscriptions and regions default to the selection saved in the profile (dashboard Goals & apps page), then
WAF_SUBSCRIPTION_IDS (comma-separated). Data goes to Cosmos DB when
WAF_COSMOS_ENDPOINT is set, otherwise to --data-dir, WAF_DATA_DIR, or ~/.waf.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from pathlib import Path

from .config import scan_scope, scope_management_groups
from .iac import BASELINES, is_iac_file, analyze, extract_files, normalize_files, review_summary
from .profile import Profile
from .scanner import run_scan
from .store import FileStore, Store, create_store
from .summary import build_summary


def _print(payload: dict) -> None:
    print(json.dumps(payload, indent=2, default=str))


async def _run(args: argparse.Namespace, store: Store) -> int:
    if args.command == "summary":
        latest = await store.load_latest()
        if latest is None:
            print("No saved scan found. Run: python -m waf.cli scan", file=sys.stderr)
            return 1
        _print(build_summary(latest, profile=await store.load_profile()))
        return 0

    if args.command == "profile":
        if args.action == "push":
            profile = Profile.model_validate_json(Path(args.file).read_text(encoding="utf-8")).touch()
            await store.save_profile(profile)
            print(f"Saved profile with {len(profile.applications)} applications.", file=sys.stderr)
        _print((await store.load_profile()).describe())
        return 0

    if args.command == "iac":
        source = Path(args.path)
        if source.is_dir():
            files = {p.relative_to(source).as_posix(): p.read_text(encoding="utf-8-sig") for p in source.rglob("*") if p.is_file()}
            files = normalize_files({k: v for k, v in files.items() if is_iac_file(k)})
        else:
            files = extract_files(source.read_bytes(), source.name)
        review = analyze(files, source.name, args.baseline)
        await store.save_iac_review(review)
        summary = review_summary(review, await store.load_profile())
        summary.pop("resource_list")
        summary["recommendations"] = [
            {k: item[k] for k in ("rule", "recommendation", "pillar", "severity", "score", "affected_resources")}
            for item in summary["recommendations"]
        ]
        _print(summary)
        return 0 if review.status == "completed" else 1

    profile = await store.load_profile()
    management_groups: list[str] = list(args.management_group)
    if args.subscription or management_groups:
        subscriptions, regions = args.subscription, args.region
    else:
        subscriptions, regions = scan_scope(profile)
        management_groups = scope_management_groups(profile)
        regions = args.region or regions
    if not subscriptions and not management_groups:
        print("No subscriptions. Pass --subscription or --management-group, select them on the dashboard, or set WAF_SUBSCRIPTION_IDS.", file=sys.stderr)
        return 2
    result = await run_scan(subscriptions, previous=await store.load_latest(), regions=regions, management_group_ids=management_groups)
    location = await store.save_scan_and_reconcile(result)
    _print(build_summary(result, profile=profile))
    print(f"\nSaved {len(result.findings)} findings to {location}", file=sys.stderr)
    failed = [status.name for status in result.collectors if not status.ok]
    return 3 if failed and len(failed) == len(result.collectors) else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m waf.cli", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data-dir", type=Path, default=None, help="use local files in this folder instead of Cosmos DB")
    parser.add_argument("-v", "--verbose", action="store_true")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="scan subscriptions and save the result")
    scan.add_argument("--subscription", action="append", default=[], help="subscription ID (repeatable)")
    scan.add_argument("--management-group", action="append", default=[], help="management group ID; scans every subscription under it (repeatable)")
    scan.add_argument("--region", action="append", default=[], help="limit to this region, e.g. eastus2 (repeatable)")
    sub.add_parser("summary", help="print the summary of the latest saved scan")
    profile = sub.add_parser("profile", help="show or upload the goal profile")
    actions = profile.add_subparsers(dest="action", required=True)
    actions.add_parser("show")
    push = actions.add_parser("push")
    push.add_argument("file", help="profile JSON file, e.g. profile.json")
    iac = sub.add_parser("iac", help="review Bicep or ARM templates before deployment (needs pwsh, PSRule.Rules.Azure, and Bicep)")
    iac.add_argument("path", help="folder, .zip, .bicep, .bicepparam, or ARM .json file")
    iac.add_argument("--baseline", default="Azure.Default", choices=sorted(BASELINES))
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING)

    async def run() -> int:
        store = FileStore(args.data_dir) if args.data_dir else create_store()
        try:
            return await _run(args, store)
        finally:
            await store.aclose()

    return asyncio.run(run())


if __name__ == "__main__":
    raise SystemExit(main())
