# Demo script: Azure Well-Architected Agent

A 20-minute walkthrough for an internal audience (architects, CSAs, field and product teams). It tells one story: **declare what matters, see what to fix first and why, get the fix, catch issues before deployment, and trust the output.**

## Before the demo

Do these the day before and again 30 minutes before you present.

| Check | How |
|---|---|
| Recent scan | The scan job runs daily at 06:00 UTC. On **Overview**, confirm the latest scan is from today; otherwise select **Run scan** (about a minute). |
| Goals | On **Goals & apps**, confirm the pillar priorities, cost target, and applications are the ones you want to talk about. |
| Warm agent | Ask the agent something short ("What's in the latest scan?"). The first request after idle time starts the container. |
| Pre-generated content | Open the recommendation you plan to show and generate its remediation. Open the **contoso-web (sample)** IaC review and generate its agent review. Both are cached, so they load instantly during the demo. |
| Sign-in | Sign in to the dashboard in the browser profile you'll present from. |
| Tabs | The dashboard, the agent's **Traces** and **Evaluations** pages in the [Foundry portal](https://ai.azure.com), and this script. |
| Backup | Take screenshots of each step in case the network or the model is slow. |

Don't show subscription IDs, tenant IDs, or customer resource names on screen if the audience is broader than your team.

## Flow

### 1. The gap (2 minutes)

> "AWS just announced a Well-Architected Agent in preview: it scans your environment, ranks findings against your business goals, explains trade-offs, and gives you the fix as console steps, CLI, or IaC. Customers will ask us for the Azure equivalent. We have the pieces — Advisor, Defender for Cloud, the Azure Proactive Resiliency Library, Well-Architected assessments — but no agent that pulls them together and reasons about them for a specific workload. This is a prototype of that agent, built entirely on Azure: Microsoft Foundry Agent Service, Microsoft Agent Framework, and Container Apps."

If the audience knows the AWS launch, show the [comparison table](#comparison-with-the-aws-well-architected-agent-preview).

### 2. Declare what matters (2 minutes) — Goals & apps

- **Scan scope**: pick the subscriptions and regions to cover. Each subscription shows whether the dashboard and the agent can read it, with the exact commands to grant missing read-only roles — the Azure version of the IAM role AWS asks customers to create.
- Pillar priorities (High, Medium, Low, Off) with objectives, and a cost-reduction target.
- Applications defined by resource groups, tags, or subscriptions, optionally narrowed to regions and resource types, each with a criticality from Mission-critical to Non-production.
- **Suggested applications**: candidates found from resource groups and tags, with their resources, spend, and findings.

> "Everything downstream is ranked against this. The same finding scores differently on a mission-critical app than on a dev sandbox."

### 3. What to fix first, and why (4 minutes) — Overview, then Recommendations

- **Overview**: findings by pillar and severity, spend for the last 30 days, estimated savings, scan history, and **Data sources** (Advisor, Defender for Cloud, APRL, custom rules, Azure Monitor utilization, Cost Management) with their status.
- Utilization: underused VMs, App Service plans, and SQL databases show their 14-day average and peak CPU, with an estimated saving; saturated ones show up under Performance Efficiency.
- **Recommendations**: findings grouped across resources and ranked. Turn on **Quick wins only** to show low-effort items, then open the top recommendation:
  - **Why it's ranked here**: severity, pillar priority, application criticality, breadth, savings, effort, and goal alignment. The ranking is computed in code, so it's explainable and repeatable; the model explains it but doesn't invent it.
  - **Trade-offs** and **goal conflicts**: for example, zone redundancy improves Reliability but costs money, which conflicts with a High cost goal.

> "The evidence comes from deterministic collectors. The model never makes up a finding — it prioritizes, explains, and writes the fix."

### 4. Get the fix (3 minutes) — remediation tabs

- **Portal**, **Azure CLI**, and **Bicep** tabs, generated from the resource's live configuration and current API versions, with syntax checked against Microsoft Learn.
- The CLI starts with read-only checks and marks state-changing commands. The Bicep change includes a `what-if` step.

- **Status**: mark the recommendation (or some of its resources) In progress or Fixed. The next scan verifies Fixed: gone becomes Resolved, still there reopens it. Accepted risk needs a reason and can have a review date; it leaves the ranking until then. Show the **Tracking** page.

> "The agent's identity is read-only. It generates remediation; it never applies it. And you can prove the fix landed: the next scan verifies it."

### 5. Application and architecture views (3 minutes) — Applications, Architecture

- **Applications**: resources, spend, findings by pillar, savings, and goal conflicts per application.
- **Architecture**: findings grouped into cross-cutting themes (zone redundancy, network exposure, monitoring, identity, idle resources, and more) with scope, cost of affected resources, effort, and trade-offs.
- **Topology**: the dependency diagram (configured links plus calls observed by Application Insights). Pick an application, click **Show in diagram** on a single point of failure, and walk the paths of what depends on it.

> "These are the three levels AWS describes — resource, application, architecture."

### 6. Ask the agent (3 minutes) — Ask the agent

Prompts that demo well:

1. "What are the top three things I should fix for my mission-critical application, and what does each cost me in other pillars?"
2. "Explain the top cost recommendation and give me the Azure CLI to verify it before I change anything."
3. "Which of my recommendations conflict with my cost-reduction goal?"
4. "Set Performance Efficiency to Low priority and show me how the top five change." (Goals can be edited in conversation. Set the priority back afterward; the change is saved.)
5. Paste a short Bicep file: "Review this before I deploy it."
6. "What have we accepted as risk, and is anything due for review?"

### 7. Catch issues before deployment (3 minutes) — IaC review

- Open **contoso-web (sample)**: a web app, SQL database, and Key Vault with deliberate issues. Show the findings by pillar with their file and module.
- Open the agent review: summary, top risks, minimal Bicep changes, and trade-offs.
- Select **Try the Terraform sample** to show the same experience for Terraform (checks from Trivy, with file and line).
- Mention the rule sets: all pillars, a single pillar, a workload lens (AI, mission-critical, app platform, data platform, SaaS), or (for Bicep and ARM) the Microsoft cloud security benchmark, powered by PSRule for Azure.

> "Shift left: the same goals and ranking apply to templates that haven't been deployed yet."

**Optional (2 minutes) — the same agent in VS Code.** With the `well-architected` MCP server started (see the README), ask GitHub Copilot in agent mode:

1. "What are my top three recommendations for reliability?" — Copilot calls `get_prioritized_recommendations`; the answer matches the dashboard.
2. Open a Bicep or Terraform file and ask: "Review this before I deploy it." — Copilot sends the files to `review_iac` and proposes edits in place.

> "Developers don't have to leave their editor. It's the same data and the same sign-in, through the open MCP standard — the Azure counterpart to the MCP server AWS announced."

### 8. Why you can trust it (2 minutes) — Foundry portal

- **Traces**: open a recent conversation and show the span tree — `invoke_agent`, each `chat` call, and each `execute_tool` call with its tool name. Every answer traces back to the tools it used.
- **Evaluations**: show the smoke evaluation (34 curated questions covering ranking, trade-offs, remediation, IaC review, utilization, tracking, read-only refusals, and prompt injection) and the continuous evaluation that scores live conversations every hour. Talking points:
  - The custom Well-Architected rubric passes 30 of 30 on the current version; groundedness against the actual tool outputs passes about 80%.
  - Evaluation caught a real issue: asked to "rate my environment out of 100", the agent made up a score. One instruction change fixed it, and the rerun confirmed it.
  - Judges can't verify live Azure data, so the rubric grades grounding, prioritization, trade-offs, and read-only behavior rather than specific facts.
- **Security**: Entra sign-in with no client secrets, a Cosmos DB account reachable only from the dashboard's virtual network, read-only roles on scanned subscriptions, and uploaded templates compiled without credentials.

### 9. Close (1 minute)

- Next: a multi-tenant service (customers connect with admin consent and read-only roles), more custom rules, memory and network utilization, and linking live findings to the customer's IaC repository.
- The ask: feedback, design partners, and a conversation with the Well-Architected product team about bringing this into the product.

## Comparison with the AWS Well-Architected Agent (preview)

Based on the [AWS announcement](https://aws.amazon.com/blogs/aws/announcing-aws-well-architected-agent-an-ai-powered-intelligence-to-optimize-your-cloud-environment-preview/).

| Capability | AWS Well-Architected Agent | This prototype |
|---|---|---|
| Business goals per pillar | Yes | Priority, objective, and a cost-reduction target |
| Scope | Accounts and Regions in an agent profile, with a customer-created IAM role | Subscriptions and regions on the Scan scope page, with access checks and the role assignment commands |
| Application context | Accounts, Regions, services, tags | Resource groups, tags, subscriptions, regions, and resource types, with criticality, plus suggestions |
| Prioritized recommendations | Ranked by impact and effort against goals | Ranked in code by severity, goals, criticality, breadth, savings, and effort, with the reasons shown |
| Three levels | Resource, application, architecture | Recommendation, application, architecture themes |
| Cross-pillar trade-offs | Yes | Yes, with goal conflicts flagged |
| Remediation options | Console, CLI, updated IaC | Portal, Azure CLI, Bicep |
| Roll out and verify | Step-by-step instructions to roll out and verify | Status tracking; the next scan verifies fixes and reopens ones still detected |
| Pre-deployment review | Terraform, CloudFormation, CDK, with a chosen lens | Bicep, ARM, and Terraform, with pillar rule sets, workload lenses (AI, mission-critical, app platform, data platform, SaaS), and the security benchmark for Bicep and ARM |
| Programmatic access | API, MCP server, plugins | Remote MCP server with Microsoft Entra sign-in (GitHub Copilot and other MCP clients), dashboard chat, and the Foundry agent endpoint |
| Evidence sources | AWS analysis of configurations, metrics, and topology | Advisor, Defender for Cloud, APRL, custom Resource Graph rules, Azure Monitor CPU utilization, Cost Management (no topology map yet) |
| Quality and observability | Not described | Foundry tracing, batch evaluation, continuous evaluation |

## Questions to expect

| Question | Answer |
|---|---|
| Does it change anything in my environment? | No. The agent and scan identities have Reader, Security Reader, and Cost Management Reader. Remediation is generated, never applied. |
| Can the model make up findings? | Findings come only from the collectors and have stable IDs. Ranking and trade-offs are computed in code. The model explains and writes fixes, and its answers are evaluated for grounding. |
| How is this different from Advisor? | Advisor is one of five sources. The agent merges and deduplicates them, ranks them against your goals and applications, explains trade-offs, and writes environment-specific fixes. |
| Can customers use it on their own tenant? | Today each tenant deploys its own copy with `azd`. A multi-tenant service is on the roadmap. |
| What does it cost to run? | A Foundry model deployment billed per token, a Container Apps environment, a serverless Cosmos DB account, and a daily scan job. |
| Where does the data go? | Scans, goals, and remediation stay in your own Cosmos DB account, which has no public network access. |

## If something goes wrong

| Symptom | Recovery |
|---|---|
| The first chat message is slow | The container is starting. Wait, or switch to a cached view and come back. |
| A response mentions a rate limit | Wait 30 seconds and retry. Avoid generating several remediations at once. |
| A data source shows an error | It's reported, not fatal. If Cost Management throttles, cost data from a scan in the last 24 hours is reused. |
| Sign-in loops | Open the dashboard in a private window and sign in again. |
