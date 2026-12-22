# Grant the read-only roles a scan needs (Reader, Security Reader, Cost Management Reader) to this deployment's
# dashboard and hosted agent identities on subscriptions or management groups, and register the resource
# providers scans read from. Run it as an Owner or User Access Administrator of those scopes, for example in
# Azure Cloud Shell:
#   pwsh ./scripts/grant-scan-access.ps1 -SubscriptionId <id>,<id> -ManagementGroupId <group-id>
# The identities come from the current azd environment; for a deployment you can't reach with azd, pass the two
# principal IDs shown on the dashboard's Scan scope page with -PrincipalId <dashboard-id>,<agent-id>.
# Then select the subscriptions or management groups on the Scan scope page (or add them to WAF_SUBSCRIPTION_IDS).
param(
    [string[]]$SubscriptionId = @(),
    [string[]]$ManagementGroupId = @(),
    [string[]]$PrincipalId = @()
)
$ErrorActionPreference = 'Stop'

function Split-List([string[]]$values) { @($values | ForEach-Object { $_ -split '[,;\s]+' } | Where-Object { $_ }) }
function Get-AzdValue([string]$name) {
    $line = azd env get-values 2>$null | Where-Object { $_ -like "$name=*" } | Select-Object -First 1
    if ($line) { return $line.Substring($name.Length + 1).Trim('"') }
    return ''
}

$subscriptions = @(Split-List $SubscriptionId)
$groups = @(Split-List $ManagementGroupId)
$principals = @(Split-List $PrincipalId)
if (-not $principals) {
    $principals = @((Get-AzdValue 'WAF_DASHBOARD_IDENTITY_PRINCIPAL_ID'), (Get-AzdValue 'AGENT_WELL_ARCHITECTED_AGENT_INSTANCE_IDENTITY_PRINCIPAL_ID') | Where-Object { $_ })
}
if (-not $principals) { throw "No identities to grant. Run this from the azd project after deploying, or pass -PrincipalId <dashboard-id>,<agent-id>." }
if (-not $subscriptions -and -not $groups) { throw "Pass -SubscriptionId and/or -ManagementGroupId." }

$roles = 'Reader', 'Security Reader', 'Cost Management Reader'
$scopes = @($subscriptions | ForEach-Object { "/subscriptions/$_" }) + @($groups | ForEach-Object { "/providers/Microsoft.Management/managementGroups/$_" })
foreach ($scope in $scopes) {
    foreach ($principal in $principals) {
        foreach ($role in $roles) {
            az role assignment create --assignee-object-id $principal --assignee-principal-type ServicePrincipal --role $role --scope $scope --only-show-errors | Out-Null
            if ($LASTEXITCODE) { throw "Couldn't assign $role to $principal on $scope. You need Owner or User Access Administrator there." }
        }
    }
    Write-Host "Granted $($roles -join ', ') on $scope to $($principals.Count) identities"
}

# Scans read Advisor, Defender for Cloud, and Cost Management, whose providers must be registered per subscription.
$query = "resourcecontainers | where type =~ 'microsoft.resources/subscriptions' and tostring(properties.state) =~ 'Enabled' | project subscriptionId"
foreach ($group in $groups) {
    $body = @{ managementGroups = @($group); query = $query } | ConvertTo-Json -Compress
    $file = New-TemporaryFile
    try {
        Set-Content $file $body
        $rows = az rest --method POST --uri 'https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01' --body "@$file" --query 'data[].subscriptionId' -o tsv
        if ($LASTEXITCODE) { throw "Couldn't list the subscriptions under management group $group." }
        $subscriptions += @($rows | Where-Object { $_ })
    } finally {
        Remove-Item $file -ErrorAction SilentlyContinue
    }
}
foreach ($sub in ($subscriptions | Select-Object -Unique)) {
    $registered = @(az provider list --subscription $sub --query "[?registrationState=='Registered'].namespace" -o tsv)
    if ($LASTEXITCODE) { throw "Couldn't read resource providers on subscription $sub." }
    $missing = @('Microsoft.Advisor', 'Microsoft.Security', 'Microsoft.CostManagement' | Where-Object { $registered -notcontains $_ })
    foreach ($namespace in $missing) {
        az provider register --namespace $namespace --subscription $sub --only-show-errors | Out-Null
        if ($LASTEXITCODE) { throw "Couldn't register $namespace on subscription $sub." }
    }
    if ($missing) { Write-Host "Registering $($missing -join ', ') on $sub; their data can take a day to appear." }
}
Write-Host "Done. Role assignments can take a few minutes to apply; then select these scopes on the dashboard's Scan scope page."
