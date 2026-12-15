# Coding Agent Instructions

This repository contains the **Azure Well-Architected Agent**, a [Microsoft Foundry hosted agent](https://learn.microsoft.com/en-us/azure/foundry/agents/concepts/hosted-agents) built with Microsoft Agent Framework (Python). It reviews Azure workloads against the five Well-Architected Framework pillars and proposes prioritized, goal-aligned remediation.

This project was built with the microsoft-foundry skill. Before working on or answering questions about foundry agents, read the microsoft-foundry skill first.

## Key files

- `azure.yaml` — azd project: Foundry project, model deployment, and the hosted agent service
- `src/well-architected-agent/main.py` — agent entry point (instructions and tools)
- `src/well-architected-agent/.agentignore` — files excluded from the code-deploy package

## Development workflow

The **Azure Developer CLI (`azd`)** manages the full lifecycle:

```bash
azd ai agent run --no-client               # Run locally on http://localhost:8088
azd ai agent invoke --local "your message" # Test the local agent
azd deploy                                 # Deploy to Foundry
azd ai agent invoke "your message"         # Invoke the deployed agent
```

## Design rules

- Deterministic collectors (Resource Graph, Advisor, Defender for Cloud, Cost Management, Azure Monitor) gather evidence; the LLM prioritizes, explains, and generates remediation. Never let the model invent findings.
- The agent identity is read-only on scanned scopes. Remediation is generated, never applied.
- Never commit scan output, subscription IDs, or secrets.
