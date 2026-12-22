# azd postdeploy hook: finish the first deployment in one command. The hosted agent's identity and endpoint
# exist only after its first deploy, so the dashboard layer is provisioned once more to grant that identity
# its read-only scan roles and let it call the dashboard's store API. Later deployments skip this.
$ErrorActionPreference = 'Stop'

function Get-AzdValue([string]$name) {
    $line = azd env get-values | Where-Object { $_ -like "$name=*" } | Select-Object -First 1
    if ($line) { return $line.Substring($name.Length + 1).Trim('"') }
    return ''
}

$agentPrincipal = Get-AzdValue 'AGENT_WELL_ARCHITECTED_AGENT_INSTANCE_IDENTITY_PRINCIPAL_ID'
$group = Get-AzdValue 'AZURE_RESOURCE_GROUP'
$app = Get-AzdValue 'WAF_DASHBOARD_NAME'
if (-not $agentPrincipal -or -not $group -or -not $app) {
    return
}
$current = az containerapp show -g $group -n $app --query "properties.template.containers[0].env[?name=='WAF_AGENT_PRINCIPAL_ID'].value | [0]" -o tsv
if ($current -eq $agentPrincipal) {
    return
}

Write-Host "Connecting the dashboard to the hosted agent (azd provision dashboard; first deployment only)..."
azd provision dashboard --no-prompt
if ($LASTEXITCODE) { throw "azd provision dashboard failed; run it yourself to finish the setup." }
Write-Host "Dashboard: $(Get-AzdValue 'WAF_DASHBOARD_URL')"
