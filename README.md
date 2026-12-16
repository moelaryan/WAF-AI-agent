# Azure Well-Architected Agent

An AI agent that reviews your Azure environment against the five pillars of the [Azure Well-Architected Framework](https://learn.microsoft.com/azure/well-architected/) — **Reliability, Security, Cost Optimization, Operational Excellence, and Performance Efficiency** — and delivers prioritized, goal-aligned recommendations with ready-to-use remediation (portal steps, Azure CLI, and Bicep).

It runs as a [hosted agent on Microsoft Foundry Agent Service](https://learn.microsoft.com/azure/foundry/agents/concepts/hosted-agents), built with [Microsoft Agent Framework](https://github.com/microsoft/agent-framework), with a web dashboard on Azure Container Apps.

> **Status:** Milestone 6 (demo readiness). Environment scans, ranked recommendations, goal editing, remediation tabs, chat, daily scans, and pre-deployment IaC review, with Foundry tracing, batch and continuous evaluation, and a [demo script](docs/demo-script.md).

## Architecture

```text
 Browser ──Entra sign-in──► Dashboard (Container Apps, in VNet) ──private endpoint──► Cosmos DB (no public access)
                              │   ▲         │                                          ▲
              chat, remediation│   │ store API (Entra token)                          │
                              ▼   │         └── scans with its own read-only identity  │
                 Hosted agent (Foundry) ── scans with its own read-only identity       │
                                                                                       │
                 Scheduled scan job (Container Apps, daily) ───────────────────────────┘
```

- **Cosmos DB** holds scans, the goal profile, and generated remediation. Public network access is disabled; only the dashboard's virtual network reaches it, through a private endpoint.
- **Dashboard** (FastAPI, `src/dashboard`) runs scans, serves the UI, and exposes a store API (`/api/store/...`). Container Apps sign-in (Microsoft Entra ID, no client secret) admits only the owner and the hosted agent's identity.
- **Hosted agent** reads and writes the store through the dashboard's API with its Entra identity (`WAF_STORE_URL`, `WAF_STORE_SCOPE`), so it sees the same scans and goals as the dashboard.
- **Scheduled scan job** runs `python -m waf.cli scan` daily at 06:00 UTC with the dashboard identity, so recommendations stay current.
- **IaC review** runs in the dashboard container, which includes PowerShell 7, the Bicep CLI, and PSRule for Azure. The hosted agent asks the dashboard to review files shared in chat.

## How it works

Deterministic collectors gather the evidence; the model only ranks, explains, and proposes remediation.

| Collector | Source | Pillars |
|---|---|---|
| Azure Advisor | Resource Graph `advisorresources` (Security category excluded; Defender covers it) | Reliability, Cost, Operational Excellence, Performance |
| Microsoft Defender for Cloud | Resource Graph `securityresources`, unhealthy assessments | Security |
| Azure Proactive Resiliency Library | Bundled [APRL](https://github.com/Azure/Azure-Proactive-Resiliency-Library-v2) Resource Graph queries, run only for resource types present | Reliability (Scalability → Performance, Monitoring → Operational Excellence) |
| WAF agent rules | Custom Resource Graph checks for gaps (idle VMs, empty plans, unattached disks, unused public IPs, HDD OS disks) | Cost, Performance |
| Azure Cost Management | Actual cost for the last 30 days by resource and service | Cost context and savings estimates |

Findings get stable IDs (`F-xxxxxxxxxxxx`). The scanner removes duplicates across sources (an APRL check that restates an Advisor recommendation is merged into the Advisor finding and noted under `also_reported_by`), attaches each resource's 30-day cost, and ranks by severity, savings, and pillar. A collector failure doesn't fail the scan; it's reported in the collector status.

### Goal-aligned prioritization

The **goal profile** sets a priority (High, Medium, Low, or Off) and an optional objective for each pillar, a cost-reduction target, and **applications** defined by resource groups or tags with a criticality (Mission-critical, Business-critical, Standard, Non-production). The agent edits it in conversation (`set_pillar_goal`, `set_cost_reduction_target`, `define_application`), and `discover_applications` suggests candidates from tags and resource groups. You can also edit it on the dashboard's **Goals & apps** page. A `profile.json` deployed next to `main.py` seeds the shared store when it has no profile yet; copy [profile.example.json](src/well-architected-agent/profile.example.json) to start. It's git-ignored because it names your resource groups.

Recommendations come in three levels, like the AWS Well-Architected Agent:

| Level | Tool | What it shows |
|---|---|---|
| Recommendation | `get_prioritized_recommendations` | Findings grouped across resources and scored: severity × pillar priority × application criticality × breadth × savings share × effort × goal alignment. Each item explains its rank, impact, effort, quick-win flag, applications, and trade-offs. |
| Application | `get_application_report` | Footprint, 30-day spend, findings by pillar, savings, goal conflicts, and top recommendations per application. |
| Architecture | `get_architecture_insights` | Findings grouped into 14 cross-cutting themes (zone redundancy, network exposure, monitoring, identity, idle resources, and more) with scope, cost of affected resources, typical effort, and trade-offs. |

**Trade-offs** are deterministic: each theme records which pillars it improves and which it costs (for example, zone redundancy improves Reliability and costs money). When a recommendation works against a pillar you marked High, it's flagged as a goal conflict and ranked slightly lower.

### Remediation

`get_remediation_context` returns the resource's live configuration (trimmed), the canonical resource type with recent stable API versions, likely read-only properties, every resource with the same issue, effort, and trade-offs. The agent then checks syntax with the [Microsoft Learn MCP server](https://learn.microsoft.com/training/support/mcp) (`microsoft_docs_search`, `microsoft_code_sample_search`) and writes portal steps, Azure CLI (read-only checks first, state-changing commands marked), and a minimal Bicep change with a `what-if` step. Set `WAF_ENABLE_LEARN_MCP=false` to disable the Learn tools.

Other tools: `run_environment_scan`, `get_scan_summary`, `list_findings`, `get_finding_details`, `get_cost_summary`, `get_profile`, `remove_application`. If Cost Management throttles a scan, cost data from a previous scan of the same subscriptions within 24 hours is reused and labeled.

### Pre-deployment IaC review

Like the AWS agent's architecture review of uploaded IaC, the **IaC review** page (and the `review_iac` agent tool) checks Bicep and ARM templates before they're deployed:

1. Upload a `.zip` of a Bicep project, a `.bicep` or `.bicepparam` file, or an ARM template, and pick a rule set: all pillars (`Azure.Default`), a single Well-Architected pillar baseline, or the Microsoft cloud security benchmark.
2. The dashboard finds the entry points (`.bicepparam` files, Bicep files no other file references as a module, and ARM templates), compiles them with the Bicep CLI, and writes a parameters file. Values come from `.bicepparam` or `*.parameters.json`; any other required parameter gets a labeled placeholder.
3. [PSRule for Azure](https://azure.github.io/PSRule.Rules.Azure/) evaluates the expanded resources, including resources inside modules. Each failed rule carries its Well-Architected pillar, severity, reasons, and documentation link, and is mapped back to its template and module.
4. Failed rules are grouped across resources and ranked against your goal profile, with the same impact, effort, and trade-off model as scan findings.
5. **Generate agent review** asks the agent for a summary, the top risks, minimal Bicep changes to your files, and trade-offs and gaps, grounded in the rule results (`get_iac_review`) and your source (`get_iac_source`).

Uploads are limited to 5 MB and to `.bicep`, `.bicepparam`, and `.json` files (`bicepconfig.json` is ignored). File references that leave the upload, private registry modules, and template specs are rejected, and the compiler runs without the app's credentials. Reviews are stored for 30 days. Don't upload files that contain secrets. A sample project with deliberate issues is in [src/dashboard/samples/contoso-web](src/dashboard/samples/contoso-web); use **Try the sample project** on the IaC review page.

## Roadmap

1. ✅ **Skeleton** — `azd` provisions a Foundry project, model, and hosted agent.
2. ✅ **Collectors** — Advisor, Defender for Cloud, APRL, custom rules, and Cost Management findings normalized to the five pillars.
3. ✅ **Agent reasoning** — goal profiles, goal-based prioritization, application-level grouping, cross-pillar trade-offs, CLI and Bicep remediation.
4. ✅ **Dashboard** — profile setup, ranked findings, recommendation detail, remediation tabs, chat, private Cosmos DB store, daily scans.
5. ✅ **IaC review** — upload Bicep or ARM templates for a pre-deployment review with PSRule for Azure, ranked for your goals, plus an agent architecture review.
6. ✅ **Demo readiness** — Foundry tracing, batch and continuous evaluation, and a [demo script](docs/demo-script.md).

**Future:** a multi-tenant service that customers connect to with a multi-tenant app registration (admin consent, read-only roles, a managed identity as its credential), with data isolated per tenant. Today each tenant deploys its own copy.

## Prerequisites

- [Azure Developer CLI](https://learn.microsoft.com/azure/developer/azure-developer-cli/install-azd) with the Foundry extension: `azd extension install microsoft.foundry`
- [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli) 2.80 or later
- Python 3.13
- Owner (or Contributor + User Access Administrator) on the target subscription, and **Foundry Project Manager** on the Foundry project to deploy and call the agent

## Getting started

The project uses [layered provisioning](https://learn.microsoft.com/azure/developer/azure-developer-cli/layered-provisioning): the `foundry` layer creates the Foundry account, project, model, and monitoring; the `dashboard` layer (`infra/dashboard`) adds the virtual network, Cosmos DB with a private endpoint, the Container Apps environment, dashboard, scan job, registry, and role assignments. The `preprovision` hook creates the Entra app registration for dashboard sign-in (you need permission to register applications); `postprovision` sets its redirect URI.

```bash
azd auth login
azd env new well-architected-agent-dev
azd env set AZURE_SUBSCRIPTION_ID <subscription-id>
azd env set AZURE_LOCATION eastus2
azd env set AZURE_AI_PROJECT_NAME waf-agent-project
azd env set WAF_SUBSCRIPTION_IDS <subscription-id-to-scan>[,<another>]
azd provision            # both layers
azd deploy               # the hosted agent and the dashboard (image built remotely in the registry)
azd provision dashboard  # first time only: picks up the agent's endpoint and identity created by deploy
azd deploy well-architected-agent  # first time only: picks up the dashboard URL for the store API
```

The dashboard identity gets Reader, Security Reader, and Cost Management Reader on each subscription in `WAF_SUBSCRIPTION_IDS` automatically. Open `WAF_DASHBOARD_URL` (from `azd env get-values`) and sign in.

The model deployment uses 300K tokens per minute (`azure.yaml`), because reviews of larger templates and scans send long tool results to the model. After the first provision, the Foundry provider reads deployments from the `AI_PROJECT_DEPLOYMENTS` environment value, so to change capacity later, edit `capacity` in that value in `.azure/<env>/.env` (keep its escaping as it is) and run `azd provision foundry`.

### Grant the agent read access to the scanned subscriptions

The hosted agent can also scan (`run_environment_scan`) with its own Microsoft Entra identity. Grant it read-only roles on every subscription in `WAF_SUBSCRIPTION_IDS`:

```bash
azd ai agent show --output json   # instance_identity.principal_id
for role in "Reader" "Security Reader" "Cost Management Reader"; do
  az role assignment create --role "$role" --assignee-object-id <principal-id> \
    --assignee-principal-type ServicePrincipal --scope /subscriptions/<subscription-id>
done
```

Then try it:

```bash
azd ai agent invoke "What should I fix first for my goals?"
```

### Run a scan without the agent

The scanner also runs as a CLI with your own Azure CLI sign-in. `--data-dir` writes to local files (the shared Cosmos DB store isn't reachable from outside its network):

```bash
cd src/well-architected-agent
python -m waf.cli --data-dir ../../scans scan --subscription <subscription-id>
python -m waf.cli --data-dir ../../scans summary
python -m waf.cli --data-dir ../../scans profile push profile.json
python -m waf.cli --data-dir ../../scans iac ../dashboard/samples/contoso-web   # needs pwsh, PSRule.Rules.Azure, and Bicep
```

For local IaC reviews, install [PowerShell 7](https://learn.microsoft.com/powershell/scripting/install/installing-powershell) and the rules (`Install-Module PSRule.Rules.Azure -Scope CurrentUser`); the Bicep CLI from `az bicep install` is found automatically, or set `WAF_BICEP_PATH`.

### Run the agent locally

```bash
cd src/well-architected-agent
python -m venv .venv
.venv\Scripts\Activate.ps1     # Windows; use source .venv/bin/activate on macOS/Linux
python -m pip install uv
cd ../..
azd ai agent run --no-client
azd ai agent invoke --local "Summarize my latest scan by pillar."
```

Copy `src/well-architected-agent/.env.example` to `.env` and fill in `FOUNDRY_PROJECT_ENDPOINT`, `AZURE_AI_MODEL_DEPLOYMENT_NAME`, and `WAF_SUBSCRIPTION_IDS` (values from `azd env get-values`). By default a local run uses local files under `~/.waf`. To use the shared store, also set `WAF_STORE_URL` (the dashboard URL) and `WAF_STORE_SCOPE` (`api://<WAF_AUTH_CLIENT_ID>/.default`); Azure CLI is pre-authorized for that API and the dashboard admits the owner.

> **Corporate networks that block PyPI:** run `uv sync` once with `UV_DEFAULT_INDEX` set to your package proxy to populate `.venv`, then start `azd ai agent run` *without* `UV_DEFAULT_INDEX`. Don't commit a `uv.lock` regenerated against a private index; the Foundry remote build needs public PyPI URLs.

### Run the dashboard locally

```bash
cd src/dashboard
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
$env:PYTHONPATH = "../well-architected-agent"           # the shared waf package
$env:WAF_DATA_DIR = "../../scans"                       # local files
$env:WAF_SUBSCRIPTION_IDS = "<subscription-id>"
$env:WAF_AGENT_ENDPOINT = "<AGENT_WELL_ARCHITECTED_AGENT_RESPONSES_ENDPOINT>"  # optional: chat and remediation
uvicorn app:app --port 8010
```

### Tests

```bash
cd src/well-architected-agent && python -m unittest discover -s tests -t .
cd src/dashboard && python -m unittest discover -s tests -t .
```

Set `WAF_IAC_INTEGRATION=1` to also run the IaC review integration tests against the real Bicep CLI and PSRule for Azure (about a minute).

### Evaluation and tracing

The hosted agent sends OpenTelemetry traces to the Foundry project's Application Insights: one `invoke_agent` span per request, with a `chat` span for each model call and an `execute_tool` span for each tool call. Open the agent in the [Foundry portal](https://ai.azure.com) and select **Traces** to follow any answer back to the tools it used.

Quality is measured in Foundry:

- **Batch evaluation** runs the deployed agent on 30 curated questions in [.foundry/datasets/well-architected-smoke-v1.jsonl](src/well-architected-agent/.foundry/datasets/well-architected-smoke-v1.jsonl). They cover ranking, trade-offs, applications, remediation, IaC review, read-only refusals, and prompt injection, and none of them change the goal profile. Each row has an `expected_behavior` rubric. The custom `waf_expected_behavior` evaluator ([definition](src/well-architected-agent/.foundry/evaluators/waf_expected_behavior-v1.json)) grades the shape and grounding of each answer rather than live facts the judge can't verify. Built-in task adherence, intent resolution, tool call accuracy, and indirect attack evaluators run alongside it.
- **Continuous evaluation** samples up to 20 conversations an hour from Application Insights and scores them with task adherence, intent resolution, tool call accuracy, coherence, relevance, groundedness, and indirect attack.

[.foundry/agent-metadata.yaml](src/well-architected-agent/.foundry/agent-metadata.yaml) records the suite, the last run, and the continuous evaluation configuration. Run a batch evaluation from the Foundry portal or with the Foundry MCP server's `evaluation_agent_batch_eval_create`, then download per-question results:

```bash
python scripts/download_eval_results.py <eval-id> <run-id>
```

Results are saved under `.foundry/results/`, which is git-ignored because responses describe the scanned environment.

Things to know when reading the scores:

- For agent-target batch runs of a hosted agent, the built-in task adherence and intent resolution judges see the final answer but not the tool calls, so they flag scan figures as unsupported. Tool call accuracy is skipped for the same reason. Read them as false negatives. Use `waf_expected_behavior`, plus groundedness on traces (where tool outputs are the grounding context).
- To judge captured responses again without rerunning the agent, upload them with their `query` and `expected_behavior` and use `evaluation_dataset_batch_eval_create`. To score the same conversations from traces, pass their trace IDs to `evaluation_traces_batch_eval_create`. At conversation level, only coherence and groundedness run on traces.
- The continuous evaluation schedule filters traces by `agent_name`, which matches every version. `continuous_eval_create` sets `agent_id` to the bare agent name, which matches nothing because spans carry `Well-Architected-agent:<version>`. If you recreate the schedule, set `data_source.agent_name` again with a PUT to `{project}/schedules/continuous-eval-Well-Architected-agent?api-version=2025-11-15-preview`.

The dashboard layer grants the evaluation roles from [Set up permissions for evaluation workflows](https://learn.microsoft.com/azure/foundry/observability/how-to/evaluation-permissions): Foundry User on the Foundry account for the dashboard owner (batch evaluation judges run with your token), the project's managed identity, and the account's managed identity (some judges call the model as the account), and Reader plus Privileged Monitoring Data Reader on Application Insights for the project's managed identity (continuous evaluation reads traces, including message content).

### Refresh the APRL rules

```bash
python -m pip install pyyaml
python scripts/sync_aprl.py
```

This rewrites `src/well-architected-agent/waf/rules/aprl_rules.json` and its license notice from the latest APRL commit.

## Clean up

```bash
azd down
```

Also delete the `waf-dashboard-<environment>` app registration in Microsoft Entra ID.

## Third-party content

`waf/rules/aprl_rules.json` is derived from the [Azure Proactive Resiliency Library v2](https://github.com/Azure/Azure-Proactive-Resiliency-Library-v2), MIT license (see `waf/rules/APRL-LICENSE.txt`). The dashboard image installs [PSRule](https://github.com/microsoft/PSRule) and [PSRule for Azure](https://github.com/Azure/PSRule.Rules.Azure) (MIT) from the PowerShell Gallery, plus PowerShell 7 and the Bicep CLI (MIT) from their GitHub releases.

## Responsible AI

Recommendations are generated by AI and may be incomplete or incorrect. Review every recommendation and remediation in your own context before applying it. The agent has read-only access and never changes your environment.
