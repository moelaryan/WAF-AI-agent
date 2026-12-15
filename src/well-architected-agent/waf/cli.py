"""Run a Well-Architected scan from the command line.

Usage (from src/well-architected-agent):
  python -m waf.cli scan [--subscription <id> ...] [--data-dir <dir>]
  python -m waf.cli summary [--data-dir <dir>]
Subscriptions default to the WAF_SUBSCRIPTION_IDS environment variable (comma-separated).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from pathlib import Path

from .config import subscription_ids_from_env
from .scanner import run_scan
from .store import load_latest, save_scan
from .summary import build_summary


def _print(summary: dict) -> None:
    print(json.dumps(summary, indent=2, default=str))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m waf.cli", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="scan subscriptions and save the result")
    scan.add_argument("--subscription", action="append", default=[], help="subscription ID (repeatable)")
    for p in (scan, sub.add_parser("summary", help="print the summary of the latest saved scan")):
        p.add_argument("--data-dir", type=Path, default=None, help="where scans are stored (default: WAF_DATA_DIR or ~/.waf)")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING)

    if args.command == "summary":
        latest = load_latest(args.data_dir)
        if latest is None:
            print("No saved scan found. Run: python -m waf.cli scan", file=sys.stderr)
            return 1
        _print(build_summary(latest))
        return 0

    subscriptions = args.subscription or subscription_ids_from_env()
    if not subscriptions:
        print("No subscriptions. Pass --subscription or set WAF_SUBSCRIPTION_IDS.", file=sys.stderr)
        return 2
    result = asyncio.run(run_scan(subscriptions, previous=load_latest(args.data_dir)))
    path = save_scan(result, args.data_dir)
    _print(build_summary(result))
    print(f"\nSaved {len(result.findings)} findings to {path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
