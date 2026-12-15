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
Write-Host "Dashboard: $url"
