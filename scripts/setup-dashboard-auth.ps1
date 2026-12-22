# azd preprovision hook: run the preflight checks, then create the Entra app registration used for dashboard
# sign-in (once per environment) and record who may sign in. Uses OpenID Connect ID tokens only, so no client secret.
$ErrorActionPreference = 'Stop'

& (Join-Path $PSScriptRoot 'preflight.ps1')
if ($LASTEXITCODE) { exit $LASTEXITCODE }

function Get-AzdValue([string]$name) {
    $line = azd env get-values | Where-Object { $_ -like "$name=*" } | Select-Object -First 1
    if ($line) { return $line.Substring($name.Length + 1).Trim('"') }
    return ''
}

$envName = Get-AzdValue 'AZURE_ENV_NAME'
$clientId = Get-AzdValue 'WAF_AUTH_CLIENT_ID'

if ($clientId -and (az ad app show --id $clientId --query appId -o tsv 2>$null)) {
    Write-Host "Dashboard sign-in app registration exists: $clientId"
} else {
    Write-Host "Creating the dashboard sign-in app registration..."
    $clientId = az ad app create `
        --display-name "waf-dashboard-$envName" `
        --sign-in-audience AzureADMyOrg `
        --enable-id-token-issuance true `
        --query appId -o tsv
    if (-not $clientId) { throw "Couldn't create the app registration. You need permission to register applications in this tenant." }
    az ad sp create --id $clientId --only-show-errors | Out-Null
    azd env set WAF_AUTH_CLIENT_ID $clientId
    Write-Host "Created app registration $clientId"
}

if (-not (Get-AzdValue 'WAF_ALLOWED_PRINCIPAL_ID')) {
    $me = az ad signed-in-user show --query id -o tsv
    azd env set WAF_ALLOWED_PRINCIPAL_ID $me
    Write-Host "Dashboard access limited to the signed-in user ($me)."
}

# Expose the dashboard API (api://<client-id>) so the hosted agent and local tools can call it with
# Entra access tokens. v2 tokens use the client ID as audience, matching browser sign-in.
$azureCli = '04b07795-8ddb-461a-bbee-02f9e1bf7b46'
$app = az ad app show --id $clientId -o json | ConvertFrom-Json
$scope = $app.api.oauth2PermissionScopes | Where-Object { $_.value -eq 'user_impersonation' } | Select-Object -First 1
$scopeId = if ($scope) { $scope.id } else { [guid]::NewGuid().ToString() }
$patch = Join-Path ([IO.Path]::GetTempPath()) "waf-app-$([guid]::NewGuid()).json"
try {
    $body = @{
        # Keep other identifier URIs, such as the MCP URL that the postprovision hook adds.
        identifierUris = @(@("api://$clientId") + @($app.identifierUris | Where-Object { $_ -and $_ -ne "api://$clientId" }))
        api = @{
            requestedAccessTokenVersion = 2
            oauth2PermissionScopes = @(@{
                id = $scopeId; value = 'user_impersonation'; type = 'User'; isEnabled = $true
                adminConsentDisplayName = 'Use the Well-Architected dashboard API'
                adminConsentDescription = 'Read and update Well-Architected scans, goals, and remediation.'
                userConsentDisplayName = 'Use the Well-Architected dashboard API'
                userConsentDescription = 'Read and update Well-Architected scans, goals, and remediation.'
            })
        }
    }
    # Sign-in and MCP tokens list the user's security groups only when teammate groups are configured.
    if (Get-AzdValue 'WAF_ALLOWED_GROUP_IDS') { $body.groupMembershipClaims = 'SecurityGroup' }
    $body | ConvertTo-Json -Depth 6 | Set-Content $patch
    az rest --method PATCH --uri "https://graph.microsoft.com/v1.0/applications/$($app.id)" --headers 'Content-Type=application/json' --body "@$patch" | Out-Null
    # Pre-authorize Azure CLI (local runs) and Visual Studio Code (GitHub Copilot's MCP sign-in) for the
    # dashboard API scope, so neither prompts for consent.
    $vscode = 'aebc6443-996d-45c2-90f0-388ff96faa56'
    @{ api = @{ preAuthorizedApplications = @(
        @{ appId = $azureCli; delegatedPermissionIds = @($scopeId) },
        @{ appId = $vscode; delegatedPermissionIds = @($scopeId) }
    ) } } |
        ConvertTo-Json -Depth 6 | Set-Content $patch
    az rest --method PATCH --uri "https://graph.microsoft.com/v1.0/applications/$($app.id)" --headers 'Content-Type=application/json' --body "@$patch" | Out-Null
} finally {
    Remove-Item $patch -ErrorAction SilentlyContinue
}
Write-Host "Dashboard API exposed as api://$clientId"
