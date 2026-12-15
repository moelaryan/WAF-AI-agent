# Azure Well-Architected Agent

An AI agent that reviews your Azure environment against the five pillars of the [Azure Well-Architected Framework](https://learn.microsoft.com/azure/well-architected/) — **Reliability, Security, Cost Optimization, Operational Excellence, and Performance Efficiency** — and delivers prioritized, goal-aligned recommendations with ready-to-use remediation (portal steps, Azure CLI, and Bicep).

It runs as a [hosted agent on Microsoft Foundry Agent Service](https://learn.microsoft.com/azure/foundry/agents/concepts/hosted-agents), built with [Microsoft Agent Framework](https://github.com/microsoft/agent-framework).

> **Status:** Milestone 3 (agent reasoning). The agent scans configured subscriptions, ranks findings against your business goals at resource, application, and architecture level, surfaces cross-pillar trade-offs, and writes portal, Azure CLI, and Bicep remediation grounded in live configuration and Microsoft Learn.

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

The **goal profile** sets a priority (High, Medium, Low, or Off) and an optional objective for each pillar, a cost-reduction target, and **applications** defined by resource groups or tags with a criticality (Mission-critical, Business-critical, Standard, Non-production). The agent edits it in conversation (`set_pillar_goal`, `set_cost_reduction_target`, `define_application`), and `discover_applications` suggests candidates from tags and resource groups. A `profile.json` deployed next to `main.py` seeds new sessions; copy [profile.example.json](src/well-architected-agent/profile.example.json) to start. It's git-ignored because it names your resource groups.

Recommendations come in three levels, like the AWS Well-Architected Agent:

| Level | Tool | What it shows |
|---|---|---|
| Recommendation | `get_prioritized_recommendations` | Findings grouped across resources and scored: severity × pillar priority × application criticality × breadth × savings share × effort × goal alignment. Each item explains its rank, impact, effort, quick-win flag, applications, and trade-offs. |
| Application | `get_application_report` | Footprint, 30-day spend, findings by pillar, savings, goal conflicts, and top recommendations per application. |
| Architecture | `get_architecture_insights` | Findings grouped into 14 cross-cutting themes (zone redundancy, network exposure, monitoring, identity, idle resources, and more) with scope, cost of affected resources, typical effort, and trade-offs. |

**Trade-offs** are deterministic: each theme records which pillars it improves and which it costs (for example, zone redundancy improves Reliability and costs money). When a recommendation works against a pillar you marked High, it's flagged as a goal conflict and ranked slightly lower.

### Remediation

`get_remediation_context` returns the resource's live configuration (trimmed), the canonical resource type with recent stable API versions, likely read-only properties, every resource with the same issue, effort, and trade-offs. The agent then checks syntax with the [Microsoft Learn MCP server](https://learn.microsoft.com/training/support/mcp) (`microsoft_docs_search`, `microsoft_code_sample_search`) and writes portal steps, Azure CLI (read-only checks first, state-changing commands marked), and a minimal Bicep change with a `what-if` step. Set `WAF_ENABLE_LEARN_MCP=false` to disable the Learn tools.

Other tools: `run_environment_scan`, `get_scan_summary`, `list_findings`, `get_finding_details`, `get_cost_summary`, `get_profile`, `remove_application`. Scans and profile edits are saved under `$HOME/.waf` (persisted per hosted-agent session); a shared store for the dashboard comes in Milestone 4. If Cost Management throttles a scan, cost data from a previous scan of the same subscriptions within 24 hours is reused and labeled.

## Roadmap

1. ✅ **Skeleton** — `azd` provisions a Foundry project, model, and hosted agent.
2. ✅ **Collectors** — Advisor, Defender for Cloud, APRL, custom rules, and Cost Management findings normalized to the five pillars.
3. ✅ **Agent reasoning** — goal profiles, goal-based prioritization, application-level grouping, cross-pillar trade-offs, CLI and Bicep remediation.
4. **Dashboard** — profile setup, ranked findings, recommendation detail, remediation tabs (with Cosmos DB storage).
5. **IaC review** — upload Bicep for pre-deployment review.
6. **Demo readiness** — evaluations and tracing.

## Prerequisites

- [Azure Developer CLI](https://learn.microsoft.com/azure/developer/azure-developer-cli/install-azd) with the Foundry extension: `azd extension install microsoft.foundry`
- [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli) 2.80 or later
- Python 3.13
- Owner (or Contributor + User Access Administrator) on the target subscription, and **Foundry Project Manager** on the Foundry project to deploy and call the agent

## Getting started

```bash
azd auth login
azd env new well-architected-agent-dev
azd env set AZURE_SUBSCRIPTION_ID <subscription-id>
azd env set AZURE_LOCATION eastus2
azd env set AZURE_AI_PROJECT_NAME waf-agent-project
azd env set WAF_SUBSCRIPTION_IDS <subscription-id-to-scan>[,<another>]
azd provision
azd deploy
```

### Grant the agent read access to the scanned subscriptions

Each hosted agent has its own Microsoft Entra identity. Find it, then grant read-only roles on every subscription in `WAF_SUBSCRIPTION_IDS`:

```bash
azd ai agent show --output json   # instance_identity.principal_id
for role in "Reader" "Security Reader" "Cost Management Reader"; do
  az role assignment create --role "$role" --assignee-object-id <principal-id> \
    --assignee-principal-type ServicePrincipal --scope /subscriptions/<subscription-id>
done
```

Then try it:

```bash
azd ai agent invoke "Scan my environment and give me the top 5 issues to fix first."
```

### Run a scan without the agent

The scanner also runs as a CLI using your own Azure CLI sign-in. Output goes to the git-ignored `scans/` folder.

```bash
cd src/well-architected-agent
python -m waf.cli scan --subscription <subscription-id> --data-dir ../../scans
python -m waf.cli summary --data-dir ../../scans
```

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

Copy `src/well-architected-agent/.env.example` to `.env` and fill in `FOUNDRY_PROJECT_ENDPOINT`, `AZURE_AI_MODEL_DEPLOYMENT_NAME`, and `WAF_SUBSCRIPTION_IDS` (values from `azd env get-values`).

> **Corporate networks that block PyPI:** run `uv sync` once with `UV_DEFAULT_INDEX` set to your package proxy to populate `.venv`, then start `azd ai agent run` *without* `UV_DEFAULT_INDEX`. Don't commit a `uv.lock` regenerated against a private index; the Foundry remote build needs public PyPI URLs.

### Tests

```bash
cd src/well-architected-agent
python -m unittest discover -s tests -t .
```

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

## Third-party content

`waf/rules/aprl_rules.json` is derived from the [Azure Proactive Resiliency Library v2](https://github.com/Azure/Azure-Proactive-Resiliency-Library-v2), MIT license (see `waf/rules/APRL-LICENSE.txt`).

## Responsible AI

Recommendations are generated by AI and may be incomplete or incorrect. Review every recommendation and remediation in your own context before applying it. The agent has read-only access and never changes your environment.
