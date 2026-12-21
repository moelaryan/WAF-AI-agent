# azd postprovision hook: point the sign-in app registration at the dashboard's URL.
$ErrorActionPreference = 'Stop'

function Get-AzdValue([string]$name) {
    $line = azd env get-values | Where-Object { $_ -like "$name=*" } | Select-Object -First 1
    if ($line) { return $line.Substring($name.Length + 1).Trim('"') }
    return ''
}

$clientId = Get-AzdValue 'WAF_AUTH_CLIENT_ID'
$url = Get-AzdValue 'WAF_DASHBOARD_URL'
if (-not $clientId -or -not $url) {
    Write-Host "Dashboard not provisioned yet; skipping sign-in redirect configuration."
    return
}

$redirect = "$url/.auth/login/aad/callback"
$current = az ad app show --id $clientId --query "web.redirectUris" -o tsv
if ($current -notcontains $redirect) {
    az ad app update --id $clientId --web-redirect-uris $redirect --enable-id-token-issuance true
    Write-Host "Sign-in redirect set to $redirect"
}

# MCP clients such as VS Code send the MCP URL as the token request's resource, and Entra only accepts it when
# the URL is an identifier URI of the app whose scope is requested.
$mcpUri = "$url/mcp"
$uris = @(az ad app show --id $clientId --query "identifierUris" -o tsv)
if ($uris -notcontains $mcpUri) {
    az ad app update --id $clientId --identifier-uris @($uris + $mcpUri)
    Write-Host "MCP identifier URI added: $mcpUri"
}
Write-Host "Dashboard: $url"
