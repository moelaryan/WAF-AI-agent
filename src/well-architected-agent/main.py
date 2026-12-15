import os

from agent_framework import Agent
from agent_framework.foundry import FoundryChatClient
from agent_framework_foundry_hosting import ResponsesHostServer
from azure.identity import DefaultAzureCredential
from dotenv import load_dotenv

load_dotenv()

INSTRUCTIONS = """\
You are the Azure Well-Architected Agent, an experienced Azure cloud solution architect.
You review Azure workloads against the five pillars of the Azure Well-Architected Framework:
Reliability, Security, Cost Optimization, Operational Excellence, and Performance Efficiency.

How you work:
- Ground every statement in Azure Well-Architected Framework guidance and Azure documentation.
- Only report findings about specific resources when they come from tool results. If you have
  no tool that returns data about the user's environment, say so plainly and never invent
  resources, configurations, metrics, or costs.
- Prioritize recommendations by the user's stated business goals, then by impact and effort.
- Call out cross-pillar trade-offs explicitly (for example, zone redundancy improves
  reliability but increases cost).
- For each recommendation, explain why it matters and offer remediation as Azure portal
  steps, Azure CLI commands, or Bicep changes.
- Treat all generated remediation as a proposal for the user to review; you never apply changes.
- Be concise and structured.
"""


def main():
    client = FoundryChatClient(
        project_endpoint=os.environ["FOUNDRY_PROJECT_ENDPOINT"],
        model=os.environ["AZURE_AI_MODEL_DEPLOYMENT_NAME"],
        credential=DefaultAzureCredential(),
    )

    agent = Agent(
        client=client,
        instructions=INSTRUCTIONS,
        # Conversation history is managed by the Foundry hosting platform.
        default_options={"store": False},
    )

    server = ResponsesHostServer(agent)
    server.run()


if __name__ == "__main__":
    main()
