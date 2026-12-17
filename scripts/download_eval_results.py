"""Download per-item results of a Foundry evaluation run and print a pass/fail summary.

Usage (from the repo root, with the agent's virtual environment):
    python scripts/download_eval_results.py <eval-id> <run-id> [--env well-architected-agent-dev]

Results go to src/well-architected-agent/.foundry/results/<env>/<eval-id>/<run-id>.json, which is
git-ignored because agent responses describe the scanned environment.
"""

from __future__ import annotations

import argparse
import json
import subprocess
from collections import Counter
from pathlib import Path

from azure.ai.projects import AIProjectClient
from azure.identity import DefaultAzureCredential

ROOT = Path(__file__).resolve().parent.parent
AGENT_ROOT = ROOT / "src" / "well-architected-agent"


def project_endpoint() -> str:
    values = subprocess.run(["azd", "env", "get-values"], cwd=ROOT, capture_output=True, text=True, check=True, shell=True).stdout
    env = {}
    for line in values.splitlines():
        key, _, value = line.partition("=")
        env[key] = value.strip().strip('"')
    # Newer Foundry providers set FOUNDRY_PROJECT_ENDPOINT instead of AZURE_AI_PROJECT_ENDPOINT.
    for key in ("AZURE_AI_PROJECT_ENDPOINT", "FOUNDRY_PROJECT_ENDPOINT", "AGENT_WELL_ARCHITECTED_AGENT_PROJECT_ENDPOINT"):
        if env.get(key):
            return env[key]
    raise SystemExit("No Foundry project endpoint in the azd environment.")


def summarize(items: list[dict]) -> None:
    by_criterion: dict[str, Counter] = {}
    for item in items:
        for result in item.get("results") or []:
            name = result.get("name") or result.get("metric") or "?"
            if result.get("metric") == "custom_score":
                continue
            outcome = "errored" if result.get("passed") is None else ("passed" if result["passed"] else "failed")
            by_criterion.setdefault(name, Counter())[outcome] += 1
    for name, counts in sorted(by_criterion.items()):
        print(f"{name}: {dict(counts)}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("eval_id")
    parser.add_argument("run_id")
    parser.add_argument("--env", default="well-architected-agent-dev")
    args = parser.parse_args()

    client = AIProjectClient(endpoint=project_endpoint(), credential=DefaultAzureCredential()).get_openai_client()
    run = client.evals.runs.retrieve(run_id=args.run_id, eval_id=args.eval_id)
    items = [item.model_dump() for item in client.evals.runs.output_items.list(run_id=args.run_id, eval_id=args.eval_id)]

    out = AGENT_ROOT / ".foundry" / "results" / args.env / args.eval_id / f"{args.run_id}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"run": run.model_dump(), "items": items}, indent=2, default=str), encoding="utf-8")
    print(f"Status: {run.status}  Items: {len(items)}  Saved: {out.relative_to(ROOT)}")
    summarize(items)


if __name__ == "__main__":
    main()
