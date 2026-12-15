# Azure Well-Architected Agent

An AI agent that reviews your Azure environment against the five pillars of the [Azure Well-Architected Framework](https://learn.microsoft.com/azure/well-architected/) — **Reliability, Security, Cost Optimization, Operational Excellence, and Performance Efficiency** — and delivers prioritized, goal-aligned recommendations with ready-to-use remediation (portal steps, Azure CLI, and Bicep).

It runs as a [hosted agent on Microsoft Foundry Agent Service](https://learn.microsoft.com/azure/foundry/agents/concepts/hosted-agents), built with [Microsoft Agent Framework](https://github.com/microsoft/agent-framework).

> **Status:** Milestone 2 (collectors). The agent scans configured subscriptions, normalizes findings to the five pillars, and answers questions grounded in the scan.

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

The agent's tools: `run_environment_scan`, `get_scan_summary`, `list_findings`, `get_finding_details`, `get_cost_summary`. Scans are saved under `$HOME/.waf` (persisted per hosted-agent session); a shared store for the dashboard comes in Milestone 4.

## Roadmap

1. ✅ **Skeleton** — `azd` provisions a Foundry project, model, and hosted agent.
2. ✅ **Collectors** — Advisor, Defender for Cloud, APRL, custom rules, and Cost Management findings normalized to the five pillars.
3. **Agent reasoning** — goal profiles, goal-based prioritization, application-level grouping, cross-pillar trade-offs, CLI and Bicep remediation.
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
