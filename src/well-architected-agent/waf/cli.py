"""Run Well-Architected scans and manage the goal profile from the command line.

Usage (from src/well-architected-agent):
  python -m waf.cli scan [--subscription <id> ...]
  python -m waf.cli summary
  python -m waf.cli profile show
  python -m waf.cli profile push <profile.json>
Subscriptions default to WAF_SUBSCRIPTION_IDS (comma-separated). Data goes to Cosmos DB when
WAF_COSMOS_ENDPOINT is set, otherwise to --data-dir, WAF_DATA_DIR, or ~/.waf.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from pathlib import Path

from .config import subscription_ids_from_env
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

    subscriptions = args.subscription or subscription_ids_from_env()
    if not subscriptions:
        print("No subscriptions. Pass --subscription or set WAF_SUBSCRIPTION_IDS.", file=sys.stderr)
        return 2
    result = await run_scan(subscriptions, previous=await store.load_latest())
    location = await store.save_scan(result)
    _print(build_summary(result, profile=await store.load_profile()))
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
    sub.add_parser("summary", help="print the summary of the latest saved scan")
    profile = sub.add_parser("profile", help="show or upload the goal profile")
    actions = profile.add_subparsers(dest="action", required=True)
    actions.add_parser("show")
    push = actions.add_parser("push")
    push.add_argument("file", help="profile JSON file, e.g. profile.json")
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
