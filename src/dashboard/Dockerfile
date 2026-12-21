FROM python:3.13-slim

# Pinned tool versions for the pre-deployment IaC review.
ARG PWSH_VERSION=7.6.11
ARG BICEP_VERSION=0.49.2
ARG PSRULE_VERSION=2.9.0
ARG PSRULE_AZURE_VERSION=1.47.0
# Trivy scans Terraform statically with the checks embedded in this binary. Avoid v0.69.4-v0.69.6 (the
# March 2026 compromised releases, CVE-2026-33634); the checksum is from the release's checksums.txt.
ARG TRIVY_VERSION=0.76.2
ARG TRIVY_SHA256=bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    POWERSHELL_TELEMETRY_OPTOUT=1 \
    WAF_BICEP_PATH=/usr/local/bin/bicep \
    WAF_PWSH_PATH=/usr/bin/pwsh \
    WAF_TRIVY_PATH=/usr/local/bin/trivy

# PowerShell and Bicep are .NET apps and need ICU; the package name carries the Debian ICU version.
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates \
       "$(apt-cache pkgnames libicu | grep -E '^libicu[0-9]+$' | sort -V | tail -n 1)" \
    && mkdir -p /opt/microsoft/powershell \
    && curl -fsSL "https://github.com/PowerShell/PowerShell/releases/download/v${PWSH_VERSION}/powershell-${PWSH_VERSION}-linux-x64.tar.gz" \
       | tar -xz -C /opt/microsoft/powershell \
    && chmod +x /opt/microsoft/powershell/pwsh \
    && ln -s /opt/microsoft/powershell/pwsh /usr/bin/pwsh \
    && curl -fsSL -o /usr/local/bin/bicep "https://github.com/Azure/bicep/releases/download/v${BICEP_VERSION}/bicep-linux-x64" \
    && chmod +x /usr/local/bin/bicep \
    && pwsh -NoProfile -NonInteractive -Command "\$ErrorActionPreference = 'Stop'; \
        Set-PSRepository PSGallery -InstallationPolicy Trusted; \
        Install-Module PSRule -RequiredVersion ${PSRULE_VERSION} -Scope AllUsers -Force; \
        Install-Module PSRule.Rules.Azure -RequiredVersion ${PSRULE_AZURE_VERSION} -Scope AllUsers -Force; \
        Import-Module PSRule.Rules.Azure" \
    && bicep --version \
    && curl -fsSL -o /tmp/trivy.tar.gz "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
    && echo "${TRIVY_SHA256}  /tmp/trivy.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy \
    && chmod 755 /usr/local/bin/trivy \
    && trivy --version \
    && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/* /tmp/*

WORKDIR /app
COPY dashboard/requirements.txt .
RUN pip install -r requirements.txt

# Shared scanner, prioritization, and IaC review package from the agent.
COPY well-architected-agent/waf ./waf
COPY dashboard/app.py dashboard/agent_client.py dashboard/render.py dashboard/mcp_server.py ./
COPY dashboard/static ./static
COPY dashboard/samples ./samples

RUN useradd --uid 10001 --no-create-home app && chown -R app /app
USER 10001

EXPOSE 8000
# The same image runs the scheduled scan job with: python -m waf.cli scan
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*"]
