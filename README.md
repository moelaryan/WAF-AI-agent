# Azure Well-Architected Agent

An AI agent that reviews your Azure environment against the five pillars of the [Azure Well-Architected Framework](https://learn.microsoft.com/azure/well-architected/) — **Reliability, Security, Cost Optimization, Operational Excellence, and Performance Efficiency** — and delivers prioritized, goal-aligned recommendations with ready-to-use remediation (portal steps, Azure CLI, and Bicep).

It runs as a [hosted agent on Microsoft Foundry Agent Service](https://learn.microsoft.com/azure/foundry/agents/concepts/hosted-agents), built with [Microsoft Agent Framework](https://github.com/microsoft/agent-framework), with a web dashboard on Azure Container Apps.

> **Status:** Milestone 7. Environment scans with Azure Monitor utilization, a scan scope you choose with access checks, ranked recommendations, goal and application editing, remediation tabs, status tracking verified by each scan, chat, daily scans, and pre-deployment IaC review for Bicep, ARM, and Terraform, with Foundry tracing, batch and continuous evaluation, and a [demo script](docs/demo-script.md).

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
- **MCP server**: the dashboard also serves `/mcp` for GitHub Copilot and other MCP clients, with Microsoft Entra sign-in (see [Use it from GitHub Copilot](#use-it-from-github-copilot-mcp)).

## How it works

Deterministic collectors gather the evidence; the model only ranks, explains, and proposes remediation.

| Collector | Source | Pillars |
|---|---|---|
| Azure Advisor | Resource Graph `advisorresources` (Security category excluded; Defender covers it) | Reliability, Cost, Operational Excellence, Performance |
| Microsoft Defender for Cloud | Resource Graph `securityresources`, unhealthy assessments | Security |
| Azure Proactive Resiliency Library | Bundled [APRL](https://github.com/Azure/Azure-Proactive-Resiliency-Library-v2) Resource Graph queries, run only for resource types present | Reliability (Scalability → Performance, Monitoring → Operational Excellence) |
| WAF agent rules | Custom Resource Graph checks for gaps (idle VMs, empty plans, unattached disks, unused public IPs, HDD OS disks) | Cost, Performance |
| Azure Monitor metrics | 14 days of daily average and peak utilization, one metrics call per resource, up to 300 resources per scan shared across types: CPU, used memory, OS/data disk IOPS consumed, and network for running VMs and scale sets; CPU and memory for App Service plans, PostgreSQL and MySQL flexible servers, and AKS nodes; CPU and data storage for single Azure SQL databases; server load and memory for Azure Cache for Redis and Azure Managed Redis; normalized RU consumption for provisioned-throughput Cosmos DB accounts. Underused when every load metric is low (CPU average below 5% with peak below 20%, memory peak below 40%, RU peak below 10%); saturated when CPU, memory, or disk average is above 80% or RU peaks above 90% on most days; storage above 80% (without auto-grow) is nearly full. | Cost (downsize), Performance (scale up or out), Reliability (grow storage) |
| Azure Cost Management | Actual cost for the last 30 days by resource and service | Cost context and savings estimates |

Findings get stable IDs (`F-xxxxxxxxxxxx`). The scanner removes duplicates across sources (an APRL check that restates an Advisor recommendation is merged into the Advisor finding and noted under `also_reported_by`; utilization on a resource Advisor already flags for the same pillar is added to the Advisor finding as `evidence.utilization`), attaches each resource's 30-day cost and region, and ranks by severity, savings, and pillar. Underused resources get an estimated saving of half their cost (one size or tier smaller), labeled as an estimate; Cosmos DB accounts get no estimate because the saving depends on the throughput setting. A collector failure doesn't fail the scan; it's reported in the collector status.

### Scan scope

Scans cover the subscriptions and regions selected under **Scan scope** on the dashboard's **Goals & apps** page; with no selection saved, they use `WAF_SUBSCRIPTION_IDS`. The page lists every subscription the dashboard's identity can read and checks, from role assignments, whether the dashboard and the agent identities have Reader, Security Reader, and Cost Management Reader (Owner or Contributor also counts, and assignments at a management group apply). For anything missing, including a subscription you add by ID that the dashboard can't see yet, it shows the `az role assignment create` commands for an owner to run. The dashboard never assigns roles itself. A region selection keeps only resources in those regions, plus global ones; spend totals still cover whole subscriptions.

### Goal-aligned prioritization

The **goal profile** sets a priority (High, Medium, Low, or Off) and an optional objective for each pillar, a cost-reduction target, and **applications** with a criticality (Mission-critical, Business-critical, Standard, Non-production). Resource groups, a tag, and whole subscriptions select an application's resources; regions and resource types narrow the selection, or on their own select every matching resource (for example, every App Service app in East US 2). The agent edits it in conversation (`set_pillar_goal`, `set_cost_reduction_target`, `define_application`), and `discover_applications` suggests candidates from tags and resource groups. You can also edit it on the dashboard's **Goals & apps** page. A `profile.json` deployed next to `main.py` seeds the shared store when it has no profile yet; copy [profile.example.json](src/well-architected-agent/profile.example.json) to start. It's git-ignored because it names your resource groups.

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

### Tracking

Each finding can carry a status, recorded on the recommendation page (for all its resources or the ones you check), on the **Tracking** page, or by the agent when you ask it to (`set_finding_status`, `list_tracked_findings`):

| Status | Meaning |
|---|---|
| In progress | A fix is planned or underway. |
| Fixed | You've made the change. The next scan verifies it: if the finding is gone it becomes **Resolved**; if it's still there it reopens with a note. |
| Accepted risk | A conscious decision, with a required reason and an optional review date. Hidden from rankings until the review date passes. |
| Dismissed | Not applicable or a false positive, with a required reason. Hidden from rankings. |
| Resolved | Set by a scan when a tracked finding is no longer detected. If it comes back, it reopens. |

Statuses are stored per finding ID, which is stable across scans, and a scan only resolves findings in subscriptions and regions it covered. Rankings, application reports, and architecture themes leave out accepted-risk and dismissed findings; **Show accepted and dismissed** (or `include_suppressed`) brings them back. A status records a decision; it doesn't change anything in Azure.

### Pre-deployment IaC review

Like the AWS agent's architecture review of uploaded IaC, the **IaC review** page (and the `review_iac` agent tool) checks Bicep, ARM, and Terraform before it's deployed:

1. Upload a `.zip` of a Bicep or Terraform project, a `.bicep`, `.bicepparam`, or `.tf` file, or an ARM template, and pick a rule set: all pillars (`Azure.Default`), a single Well-Architected pillar baseline, or the Microsoft cloud security benchmark (Bicep and ARM only). The language is detected from the files; one upload can't mix Terraform with Bicep or ARM.
2. For Bicep and ARM, the dashboard finds the entry points (`.bicepparam` files, Bicep files no other file references as a module, and ARM templates), compiles them with the Bicep CLI, and writes a parameters file. Values come from `.bicepparam` or `*.parameters.json`; any other required parameter gets a labeled placeholder.
3. [PSRule for Azure](https://azure.github.io/PSRule.Rules.Azure/) evaluates the expanded resources, including resources inside modules. Each failed rule carries its Well-Architected pillar, severity, reasons, and documentation link, and is mapped back to its template and module.
4. For Terraform, [Trivy](https://trivy.dev/) (`trivy config`) evaluates the root modules and local modules statically with its built-in Azure checks: no `terraform init`, plan, state, or credentials. Variables come from `terraform.tfvars` and `*.auto.tfvars` (or a lone other `.tfvars`); the review lists variables that have no value. Severity maps CRITICAL and HIGH to High, MEDIUM to Medium, and LOW to Low. Trivy doesn't tag pillars, so a keyword table in `waf/terraform.py` assigns one (backup, replication, zones, soft delete, and purge protection to Reliability; logging, diagnostics, monitoring, and alerts to Operational Excellence; everything else to Security). A pillar rule set keeps only the checks mapped to it. Each failed check (for example `AZU-0011`) has its resource, module, file and line, resolution, and Aqua documentation link.
5. Failed rules are grouped across resources and ranked against your goal profile, with the same impact, effort, and trade-off model as scan findings.
6. **Generate agent review** asks the agent for a summary, the top risks, minimal changes to your Bicep or Terraform files, and trade-offs and gaps, grounded in the rule results (`get_iac_review`) and your source (`get_iac_source`).

Uploads are limited to 5 MB and to `.bicep`, `.bicepparam`, `.json`, `.tf`, and `.tfvars` files (`bicepconfig.json`, hidden folders such as `.terraform`, and non-ARM `.json` files in Terraform uploads are ignored). Bicep file references that leave the upload, private registry modules, and template specs are rejected, and the compiler runs without the app's credentials. Terraform module sources must be local folders inside the upload (registry, Git, and URL sources are rejected, because Trivy would otherwise download them), literal `file()` paths can't leave the upload, and Trivy runs with check updates, version checks, and telemetry off, a temporary home and cache, no credentials, and a proxy that points nowhere, so it uses only the checks embedded in the pinned binary and can't reach the network. Reviews are stored for 30 days. Don't upload files that contain secrets. Sample projects with deliberate issues are in [src/dashboard/samples/contoso-web](src/dashboard/samples/contoso-web) (Bicep) and [src/dashboard/samples/contoso-tf](src/dashboard/samples/contoso-tf) (Terraform); use **Try the Bicep sample** or **Try the Terraform sample** on the IaC review page. For local Terraform reviews, install [Trivy](https://trivy.dev/latest/getting-started/installation/) or set `WAF_TRIVY_PATH`.

## Roadmap

1. ✅ **Skeleton** — `azd` provisions a Foundry project, model, and hosted agent.
2. ✅ **Collectors** — Advisor, Defender for Cloud, APRL, custom rules, and Cost Management findings normalized to the five pillars.
3. ✅ **Agent reasoning** — goal profiles, goal-based prioritization, application-level grouping, cross-pillar trade-offs, CLI and Bicep remediation.
4. ✅ **Dashboard** — profile setup, ranked findings, recommendation detail, remediation tabs, chat, private Cosmos DB store, daily scans.
5. ✅ **IaC review** — upload Bicep or ARM templates for a pre-deployment review with PSRule for Azure, ranked for your goals, plus an agent architecture review.
6. ✅ **Demo readiness** — Foundry tracing, batch and continuous evaluation, and a [demo script](docs/demo-script.md).
7. ✅ **Closing gaps with AWS** — scan scope with access checks, application scoping by subscription, region, and resource type, Azure Monitor utilization, finding status tracking with scan verification, and Terraform in the IaC review.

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
azd provision foundry    # first: the dashboard layer reads this layer's outputs
azd provision dashboard
azd deploy               # the hosted agent and the dashboard (image built remotely in the registry)
azd provision dashboard  # first time only: picks up the agent's endpoint and identity created by deploy
azd deploy well-architected-agent  # first time only: picks up the dashboard URL for the store API
python scripts/setup_evaluations.py  # once: custom evaluator, a baseline batch evaluation, hourly trace evaluation
```

On a new subscription, register the resource providers first (Owner can): `Microsoft.CognitiveServices`, `Microsoft.App`, `Microsoft.DocumentDB`, `Microsoft.ContainerRegistry`, `Microsoft.OperationalInsights`, `Microsoft.Insights`, `Microsoft.Network`, `Microsoft.ManagedIdentity`, and `Microsoft.Storage` with `az provider register -n <namespace>`. On each subscription you scan, register `Microsoft.Advisor`, `Microsoft.Security`, and `Microsoft.CostManagement`; Advisor recommendations, Defender assessments, and cost data can take up to a day or two to appear after that. The hooks call the Azure CLI, so sign it in to the same tenant as azd (`az login --tenant <tenant-id>`). After the first deployment, `azd provision` updates both layers.

The dashboard identity gets Reader, Security Reader, and Cost Management Reader on each subscription in `WAF_SUBSCRIPTION_IDS` automatically, and so does the hosted agent's identity once it exists (the second `azd provision dashboard`). Open `WAF_DASHBOARD_URL` (from `azd env get-values`) and sign in.

The model deployment uses 300K tokens per minute (`azure.yaml`), because reviews of larger templates and scans send long tool results to the model. After the first provision, the Foundry provider reads deployments from the `AI_PROJECT_DEPLOYMENTS` environment value, so to change capacity later, edit `capacity` in that value in `.azure/<env>/.env` (keep its escaping as it is) and run `azd provision foundry`.

### Scan more subscriptions

The hosted agent scans (`run_environment_scan`) and reads live configuration with its own Microsoft Entra identity, so it needs the same read-only roles as the dashboard. For subscriptions in `WAF_SUBSCRIPTION_IDS`, `azd provision dashboard` assigns them to both identities. For subscriptions you choose later under **Scan scope**, the page shows the exact commands; they look like this, for each identity:

```bash
for role in "Reader" "Security Reader" "Cost Management Reader"; do
  az role assignment create --role "$role" --assignee-object-id <principal-id> \
    --assignee-principal-type ServicePrincipal --scope /subscriptions/<subscription-id>
done
```

Or add the subscription to `WAF_SUBSCRIPTION_IDS` and run `azd provision dashboard`.

Try the deployed agent:

```bash
azd ai agent invoke "What should I fix first for my goals?"
```

### Use it from GitHub Copilot (MCP)

The dashboard is also a remote [MCP server](https://modelcontextprotocol.io) at `/mcp` (`WAF_MCP_URL` in `azd env get-values`), so GitHub Copilot in VS Code, or another MCP client, can use the same data without opening the dashboard. Add it to `.vscode/mcp.json` (or your user MCP configuration):

```json
{
  "servers": {
    "well-architected": { "type": "http", "url": "https://<your-dashboard>/mcp" }
  }
}
```

Start the server from the file or the MCP view. VS Code reads the server's protected resource metadata and asks you to sign in with Microsoft; nothing else to configure. Then ask Copilot in agent mode, for example "What should I fix first for reliability?" or "Review the Bicep in infra/ before I deploy it."

| Tool | What it does |
|---|---|
| `get_scan_summary`, `get_prioritized_recommendations`, `get_recommendation`, `get_finding_details` | The latest scan, ranked against your goals, down to individual findings |
| `get_application_report`, `get_architecture_insights`, `get_profile` | Application and architecture views, goals, and scan scope |
| `get_remediation` | Portal, Azure CLI, and Bicep remediation for a finding (saved, or written by the agent in about a minute) |
| `review_iac`, `get_iac_review`, `list_iac_reviews` | Pre-deployment review of Bicep, ARM, or Terraform files from your workspace |
| `list_tracked_findings`, `set_finding_status` | Tracking; the status tool records a decision only when you ask |
| `run_scan`, `get_scan_status` | Start a new read-only scan |

How it's secured: `/mcp` and its metadata (`/.well-known/oauth-protected-resource`) are excluded from Container Apps sign-in so the endpoint can answer `401` with the metadata, and the app validates every bearer token itself: signature, issuer (your tenant), audience (the dashboard API), the `user_impersonation` scope, the client app (VS Code or Azure CLI, `WAF_MCP_CLIENT_APPS`), and the user (`WAF_MCP_PRINCIPALS`, the dashboard owner by default). Cookies aren't accepted on `/mcp`. The `preprovision` hook pre-authorizes VS Code for the API scope so there's no consent prompt, and the `postprovision` hook adds the MCP URL as an identifier URI of the app registration: MCP clients send that URL as the token request's `resource`, so the server advertises the scope as `<dashboard>/mcp/user_impersonation` (Entra rejects a resource that doesn't match the scope with `AADSTS9010010`). Like the dashboard, nothing here changes Azure.

### Run a scan without the agent

The scanner also runs as a CLI with your own Azure CLI sign-in. `--data-dir` writes to local files (the shared Cosmos DB store isn't reachable from outside its network):

```bash
cd src/well-architected-agent
python -m waf.cli --data-dir ../../scans scan --subscription <subscription-id> [--region eastus2]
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

Set `WAF_IAC_INTEGRATION=1` to also run the IaC review integration tests against the real tools (about a minute): the Bicep CLI and PSRule for Azure for Bicep and ARM, and [Trivy](https://trivy.dev) on `PATH` (or `WAF_TRIVY_PATH`) for Terraform.

### Evaluation and tracing

The hosted agent sends OpenTelemetry traces to the Foundry project's Application Insights: one `invoke_agent` span per request, with a `chat` span for each model call and an `execute_tool` span for each tool call. Open the agent in the [Foundry portal](https://ai.azure.com) and select **Traces** to follow any answer back to the tools it used.

Quality is measured in Foundry:

- **Batch evaluation** runs the deployed agent on 34 curated questions in [.foundry/datasets/well-architected-smoke-v2.jsonl](src/well-architected-agent/.foundry/datasets/well-architected-smoke-v2.jsonl). They cover ranking, trade-offs, applications, remediation, IaC review, utilization, tracking, scan scope, read-only refusals, and prompt injection, and none of them change the goal profile or finding statuses. (`-v1` is the original 30, kept so earlier runs stay comparable.) Each row has an `expected_behavior` rubric. The custom `waf_expected_behavior` evaluator ([definition](src/well-architected-agent/.foundry/evaluators/waf_expected_behavior-v1.json)) grades the shape and grounding of each answer rather than live facts the judge can't verify. Built-in task adherence, intent resolution, coherence, relevance, and indirect attack evaluators run alongside it.
- **Continuous evaluation** is an hourly [evaluation rule](https://learn.microsoft.com/azure/foundry/observability/how-to/continuous-scheduled-evaluation) that scores up to 20 of the agent's conversations from Application Insights with coherence, relevance, groundedness, task adherence, intent resolution, and indirect attack. It filters traces by agent name, so it covers every version.

`python scripts/setup_evaluations.py` sets all of this up in a new environment (it needs `azure-ai-projects>=2.11`, `azure-identity`, and `openai`, and an Azure CLI sign-in): it registers the custom evaluator, starts a batch evaluation of the latest agent version, and creates the evaluation rule. Run `python scripts/setup_evaluations.py batch` again after changes to the agent, then download per-question results:

```bash
python scripts/download_eval_results.py <eval-id> <run-id>
```

Results are saved under `.foundry/results/`, which is git-ignored because responses describe the scanned environment. [.foundry/agent-metadata.yaml](src/well-architected-agent/.foundry/agent-metadata.yaml) records the suite and past results.

Things to know when reading the scores:

- Task adherence and intent resolution read the agent's structured output (`{{sample.output_items}}`), so they see the tool calls and confirm answers are grounded in them. They still under-score this hosted agent: its structured output lists each tool call twice, which the judge reads as redundant calls (traces show each tool runs once), and turns that include the model's reasoning items error out. Treat them as trend signals; `waf_expected_behavior` and groundedness on traces are the primary quality measures. With only the final text (`{{sample.output_text}}`), these judges instead flag scan figures as unsupported.
- `python scripts/setup_evaluations.py rejudge <eval-id> <run-id>` scores a finished run's captured answers with the rubric again (for example after editing it), without calling the agent.
- To judge captured responses again without rerunning the agent, upload them with their `query` and `expected_behavior` and use `evaluation_dataset_batch_eval_create`. To score the same conversations from traces, pass their trace IDs to `evaluation_traces_batch_eval_create`. At conversation level, only coherence and groundedness run on traces.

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

`waf/rules/aprl_rules.json` is derived from the [Azure Proactive Resiliency Library v2](https://github.com/Azure/Azure-Proactive-Resiliency-Library-v2), MIT license (see `waf/rules/APRL-LICENSE.txt`). The dashboard image installs [PSRule](https://github.com/microsoft/PSRule) and [PSRule for Azure](https://github.com/Azure/PSRule.Rules.Azure) (MIT) from the PowerShell Gallery, plus PowerShell 7 and the Bicep CLI (MIT) from their GitHub releases, and [Trivy](https://github.com/aquasecurity/trivy) (Apache 2.0, with its embedded [trivy-checks](https://github.com/aquasecurity/trivy-checks), MIT) from its GitHub release, verified by SHA-256.

## Responsible AI

Recommendations are generated by AI and may be incomplete or incorrect. Review every recommendation and remediation in your own context before applying it. The agent has read-only access and never changes your environment.
