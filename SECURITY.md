# Security

## Reporting a vulnerability

Please don't report security vulnerabilities through public GitHub issues, discussions, or pull requests.

Report them privately with GitHub's [private vulnerability reporting](https://docs.github.com/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability): on this repository's **Security** tab, choose **Report a vulnerability**. Include:

- The affected component (hosted agent, dashboard, MCP server, IaC review, infrastructure templates, or scripts) and the commit you tested.
- Steps to reproduce, and what an attacker could do.
- Any proof-of-concept code or logs, with subscription IDs, tenant IDs, tokens, and other secrets removed.

This is a community prototype maintained on a best-effort basis, with no guaranteed response time. Fixes go to the `main` branch; there are no maintained release branches.

## Scope

In scope: the code and templates in this repository, for example authentication and authorization of the dashboard and the `/mcp` endpoint, handling of uploaded IaC files, cross-site request protections, and the permissions the templates assign.

Out of scope: vulnerabilities in Azure services, Microsoft Foundry, GitHub, or third-party tools this project uses (report those to their owners; for Microsoft services, use the [Microsoft Security Response Center](https://msrc.microsoft.com/create-report)), and findings that require an attacker who already has Owner or Contributor on the deployment's subscription.

## Security model

Each deployment runs in its owner's own Azure subscription and Microsoft Entra tenant; nothing is sent to a shared service run by this project. In short:

- The scanning identities are read-only (Reader, Security Reader, Cost Management Reader). Remediation is generated, never applied, and the dashboard never assigns roles.
- The dashboard requires Microsoft Entra sign-in and admits only the owner and the users and security groups listed in the deployment's environment. The MCP endpoint validates every bearer token itself (signature, issuer, audience, scope, client application, and user or group) and never accepts cookies.
- Data is stored in Cosmos DB reachable only through a private endpoint in the dashboard's virtual network.
- Uploaded IaC is treated as untrusted: size and file-type limits, no references outside the upload or to private registries, and the Bicep compiler, PSRule, and Trivy run without the app's credentials or network access to registries.

See [AGENTS.md](AGENTS.md) for the design rules contributions must keep.
