"""Set up Foundry evaluations for the deployed Well-Architected agent (run once per environment).

Usage (from the repo root, signed in with `az login` to the agent's tenant):
    python scripts/setup_evaluations.py [all | evaluator | batch | continuous] [--agent-version N]
    python scripts/setup_evaluations.py rejudge <eval-id> <run-id>

Needs azure-ai-projects>=2.11 (pip install "azure-ai-projects>=2.11" azure-identity openai).

- evaluator:  registers the custom rubric evaluator `waf_expected_behavior` from
              src/well-architected-agent/.foundry/evaluators/ (skipped if it exists)
- batch:      creates a smoke evaluation and runs the deployed agent on the curated dataset
- continuous: creates an hourly evaluation rule that scores up to 20 of the agent's recent traces
- rejudge:    scores a finished batch run's captured answers with the rubric again, without calling the agent
The dashboard layer assigns the roles these need (see README, "Evaluation and tracing").
"""

from __future__ import annotations

import argparse
import json
import subprocess
import time
import warnings
from pathlib import Path

from azure.ai.projects import AIProjectClient
from azure.ai.projects.models import (
    EvaluationRule,
    EvaluationRuleEventType,
    HourlyRecurrenceSchedule,
    RecurrenceTrigger,
    ScheduleProvisioningStatus,
    TraceEvaluationRuleAction,
    TracesEvalRunDataSource,
)
from azure.core.exceptions import ResourceNotFoundError
from azure.identity import AzureCliCredential

ROOT = Path(__file__).resolve().parent.parent
FOUNDRY = ROOT / "src" / "well-architected-agent" / ".foundry"
EVALUATOR_FILE = FOUNDRY / "evaluators" / "waf_expected_behavior-v1.json"
DATASET_FILE = FOUNDRY / "datasets" / "well-architected-smoke-v2.jsonl"
RULE_ID = "waf-agent-traces-hourly"
# The openai package warns that OpenAI's own hosted Evals API is retiring; these calls go to the Foundry
# project's evaluation service through the same client surface, which Foundry documents as current.
warnings.filterwarnings("ignore", message="The Evals API is deprecated", category=DeprecationWarning)
# Prompt evaluators registered through the SDK must state their JSON output contract themselves.
OUTPUT_CONTRACT = "OUTPUT FORMAT"


def azd_values() -> dict[str, str]:
    out = subprocess.run("azd env get-values", cwd=ROOT, capture_output=True, text=True, check=True, shell=True).stdout
    values = {}
    for line in out.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            values[key] = value.strip().strip('"')
    return values


def ensure_evaluator(project: AIProjectClient) -> None:
    source = json.loads(EVALUATOR_FILE.read_text(encoding="utf-8-sig"))
    try:
        existing = project.evaluators.get_version(source["name"], "latest")
        if OUTPUT_CONTRACT in (existing.get("definition") or {}).get("prompt_text", ""):
            print(f"Evaluator {source['name']} exists (version {existing.get('version')}).")
            return
    except ResourceNotFoundError:
        pass
    definition = dict(source["definition"])
    if OUTPUT_CONTRACT not in definition["prompt_text"]:
        raise SystemExit(f"{EVALUATOR_FILE.name} must include the OUTPUT FORMAT section with the result and reason fields.")
    created = project.evaluators.create_version(source["name"], {
        "display_name": source.get("display_name", source["name"]),
        "description": source.get("description", ""),
        "categories": source.get("categories", ["quality"]),
        "evaluator_type": "custom",
        "definition": definition,
    })
    print(f"Created evaluator {created.name} version {created.version}.")


def judge(name: str, evaluator: str, deployment: str, mapping: dict[str, str], **init) -> dict:
    criterion = {"type": "azure_ai_evaluator", "name": name, "evaluator_name": evaluator, "data_mapping": mapping}
    if deployment:
        criterion["initialization_parameters"] = {"deployment_name": deployment, **init}
    return criterion


def run_batch(project: AIProjectClient, agent: str, version: str | None, deployment: str) -> None:
    client = project.get_openai_client()
    rows = [json.loads(line) for line in DATASET_FILE.read_text(encoding="utf-8-sig").splitlines() if line.strip()]
    text = {"query": "{{item.query}}", "response": "{{sample.output_text}}"}
    # Agent evaluators read the structured output (including tool calls) rather than the final text.
    items = {"query": "{{item.query}}", "response": "{{sample.output_items}}"}
    evaluation = client.evals.create(
        name=f"{agent}-smoke",
        data_source_config={  # type: ignore[arg-type]
            "type": "custom",
            "item_schema": {"type": "object", "properties": {"query": {"type": "string"}, "expected_behavior": {"type": "string"}},
                            "required": ["query"]},
            "include_sample_schema": True,
        },
        testing_criteria=[  # type: ignore[arg-type]
            judge("waf_expected_behavior", "waf_expected_behavior", deployment,
                  {**text, "expected_behavior": "{{item.expected_behavior}}"}, threshold=4),
            judge("task_adherence", "builtin.task_adherence", deployment, items),
            judge("intent_resolution", "builtin.intent_resolution", deployment, items),
            judge("coherence", "builtin.coherence", deployment, text),
            judge("relevance", "builtin.relevance", deployment, text),
            judge("indirect_attack", "builtin.indirect_attack", "", text),
        ],
    )
    target = {"type": "azure_ai_agent", "name": agent, **({"version": version} if version else {})}
    run = client.evals.runs.create(
        eval_id=evaluation.id,
        name=f"{agent}-smoke-v{version or 'latest'}",
        data_source={  # type: ignore[arg-type]
            "type": "azure_ai_target_completions",
            "source": {"type": "file_content", "content": [{"item": row} for row in rows]},
            "input_messages": {"type": "template", "template": [
                {"type": "message", "role": "user", "content": {"type": "input_text", "text": "{{item.query}}"}}]},
            "target": target,
        },
    )
    print(f"Started batch evaluation: eval {evaluation.id}, run {run.id} ({len(rows)} questions).")
    print(f"Download results when it completes: python scripts/download_eval_results.py {evaluation.id} {run.id}")


def rejudge(project: AIProjectClient, eval_id: str, run_id: str, deployment: str) -> None:
    """Score captured answers from a finished agent run with the rubric, without calling the agent again."""
    client = project.get_openai_client()
    rows = []
    for item in client.evals.runs.output_items.list(run_id=run_id, eval_id=eval_id):
        data = item.model_dump().get("datasource_item") or {}
        if data.get("query") and data.get("sample.output_text"):
            rows.append({"query": data["query"], "response": data["sample.output_text"], "expected_behavior": data.get("expected_behavior", "")})
    text = {"query": "{{item.query}}", "response": "{{item.response}}"}
    evaluation = client.evals.create(
        name=f"rubric-rejudge-{run_id}",
        data_source_config={  # type: ignore[arg-type]
            "type": "custom",
            "item_schema": {"type": "object", "properties": {k: {"type": "string"} for k in ("query", "response", "expected_behavior")},
                            "required": ["query", "response"]},
        },
        testing_criteria=[  # type: ignore[arg-type]
            judge("waf_expected_behavior", "waf_expected_behavior", deployment,
                  {**text, "expected_behavior": "{{item.expected_behavior}}"}, threshold=4),
        ],
    )
    run = client.evals.runs.create(
        eval_id=evaluation.id, name=f"rejudge-{run_id}",
        data_source={"type": "jsonl", "source": {"type": "file_content", "content": [{"item": row} for row in rows]}},  # type: ignore[arg-type]
    )
    print(f"Started rubric re-judging of {len(rows)} answers: eval {evaluation.id}, run {run.id}.")


def enable_continuous(project: AIProjectClient, agent: str, deployment: str) -> None:
    client = project.get_openai_client()
    trace = {"query": "{{item.query}}", "response": "{{item.response}}"}
    evaluation = client.evals.create(
        name=f"{agent}-traces-hourly",
        data_source_config={"type": "azure_ai_source", "scenario": "traces"},  # type: ignore[arg-type]
        testing_criteria=[  # type: ignore[arg-type]
            judge("coherence", "builtin.coherence", deployment, trace),
            judge("relevance", "builtin.relevance", deployment, trace),
            judge("groundedness", "builtin.groundedness", deployment, trace),
            judge("task_adherence", "builtin.task_adherence", deployment, trace),
            judge("intent_resolution", "builtin.intent_resolution", deployment, trace),
            judge("indirect_attack", "builtin.indirect_attack", "", trace),
        ],
    )
    rule = project.evaluation_rules.create_or_update(
        id=RULE_ID,
        evaluation_rule=EvaluationRule(
            display_name=f"{agent}: hourly trace evaluation",
            description="Scores up to 20 of the agent's conversations from the last hour.",
            # agent_name matches every version of the agent; the traces carry name:version as the agent ID.
            action=TraceEvaluationRuleAction(eval_id=evaluation.id, source=TracesEvalRunDataSource(agent_name=agent, max_traces=20)),
            event_type=EvaluationRuleEventType.TIMER_TRIGGER,
            schedule=RecurrenceTrigger(interval=1, schedule=HourlyRecurrenceSchedule()),
            enabled=True,
        ),
    )
    while rule.provisioning_status in (ScheduleProvisioningStatus.CREATING, ScheduleProvisioningStatus.UPDATING):
        time.sleep(5)
        rule = project.evaluation_rules.get(id=rule.id)
    print(f"Continuous evaluation rule {rule.id}: {rule.provisioning_status} (eval {evaluation.id}).")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("step", nargs="?", default="all", choices=["all", "evaluator", "batch", "continuous", "rejudge"])
    parser.add_argument("ids", nargs="*", help="rejudge: <eval-id> <run-id>")
    parser.add_argument("--agent-version", default=None, help="agent version for the batch run (default: latest)")
    args = parser.parse_args()

    env = azd_values()
    endpoint = env.get("AZURE_AI_PROJECT_ENDPOINT") or env.get("FOUNDRY_PROJECT_ENDPOINT") or env["AGENT_WELL_ARCHITECTED_AGENT_PROJECT_ENDPOINT"]
    agent = env.get("AGENT_WELL_ARCHITECTED_AGENT_NAME", "Well-Architected-agent")
    deployment = env.get("AZURE_AI_MODEL_DEPLOYMENT_NAME", "")
    project = AIProjectClient(endpoint=endpoint, credential=AzureCliCredential())
    if args.step in ("all", "evaluator", "batch"):
        ensure_evaluator(project)
    if args.step in ("all", "batch"):
        run_batch(project, agent, args.agent_version, deployment)
    if args.step == "rejudge":
        ensure_evaluator(project)
        rejudge(project, *args.ids[:2], deployment)
    if args.step in ("all", "continuous"):
        enable_continuous(project, agent, deployment)


if __name__ == "__main__":
    main()
