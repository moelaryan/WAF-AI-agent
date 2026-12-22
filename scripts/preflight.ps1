# Preflight checks before deploying: tools, sign-in, permissions, app registration rights, resource
# providers, and model quota. The preprovision hook runs it until it passes once per azd environment;
# run it yourself any time with: pwsh ./scripts/preflight.ps1 -Force
# Read-only except for safe fixes: it registers missing resource providers, sets WAF_SUBSCRIPTION_IDS to the
# deployment subscription when it's empty, and defaults AZURE_AI_PROJECT_NAME.
param([switch]$Force)
$ErrorActionPreference = 'Stop'

function Get-AzdValue([string]$name) {
    $line = azd env get-values | Where-Object { $_ -like "$name=*" } | Select-Object -First 1
    if ($line) { return $line.Substring($name.Length + 1).Trim('"') }
    return ''
}

$failures = [System.Collections.Generic.List[string]]::new()
function Pass([string]$message) { Write-Host "  [ok]   $message" -ForegroundColor Green }
function Warn([string]$message) { Write-Host "  [warn] $message" -ForegroundColor Yellow }
function Fail([string]$message) { $failures.Add($message); Write-Host "  [fail] $message" -ForegroundColor Red }

if (-not $Force -and (Get-AzdValue 'WAF_PREFLIGHT_PASSED') -eq 'true') {
    Write-Host "Preflight checks passed earlier for this environment (re-run: pwsh ./scripts/preflight.ps1 -Force)."
    return
}
Write-Host "Preflight checks"

# ---------- Tools ----------
$azdVersion = [version]((azd version --output json | ConvertFrom-Json).azd.version -replace '-.*$', '')
if ($azdVersion -ge [version]'1.27.1') { Pass "Azure Developer CLI $azdVersion" } else { Fail "Azure Developer CLI $azdVersion is too old; install 1.27.1 or later (https://aka.ms/azd-install)." }
$extensions = azd extension list --installed --output json 2>$null | ConvertFrom-Json
if ($extensions | Where-Object { $_.id -eq 'azure.ai.agents' }) { Pass "azd extension azure.ai.agents" }
else { Fail "The azd Foundry agents extension is missing: azd extension install azure.ai.agents" }
$azVersion = [version](az version -o json | ConvertFrom-Json).'azure-cli'
if ($azVersion -ge [version]'2.80.0') { Pass "Azure CLI $azVersion" } else { Fail "Azure CLI $azVersion is too old; install 2.80 or later." }

# ---------- Settings and sign-in ----------
$subscription = Get-AzdValue 'AZURE_SUBSCRIPTION_ID'
$location = Get-AzdValue 'AZURE_LOCATION'
if (-not $subscription -or -not $location) {
    Fail "Set the deployment subscription and region: azd env set AZURE_SUBSCRIPTION_ID <id>; azd env set AZURE_LOCATION eastus2"
}
$account = az account show -o json 2>$null | ConvertFrom-Json
if (-not $account) {
    Fail "Azure CLI isn't signed in. The deployment hooks use it: az login --tenant <tenant-id>"
} elseif ($subscription) {
    $target = az account show --subscription $subscription -o json 2>$null | ConvertFrom-Json
    if (-not $target) {
        Fail "Azure CLI ($($account.user.name)) can't see subscription $subscription. Sign it in to that subscription's tenant: az login --tenant <tenant-id>"
    } else {
        $azdTenant = Get-AzdValue 'AZURE_TENANT_ID'
        if ($azdTenant -and $azdTenant -ne $target.tenantId) { Fail "azd uses tenant $azdTenant but the subscription is in $($target.tenantId). Run azd auth login --tenant-id $($target.tenantId)." }
        else { Pass "Azure CLI signed in as $($account.user.name) with access to $($target.name)" }
    }
}

$scanned = @((Get-AzdValue 'WAF_SUBSCRIPTION_IDS') -split '[,;]' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
if (-not (Get-AzdValue 'AZURE_AI_PROJECT_NAME')) {
    azd env set AZURE_AI_PROJECT_NAME waf-agent-project | Out-Null
    Pass "Foundry project name: waf-agent-project"
}
if (-not $scanned -and $subscription) {
    azd env set WAF_SUBSCRIPTION_IDS $subscription | Out-Null
    $scanned = @($subscription)
    Pass "Scans cover the deployment subscription (set WAF_SUBSCRIPTION_IDS to scan others, or pick them later on the Scan scope page)"
}

# ---------- Permissions ----------
$me = if ($account -and $account.user.type -eq 'user') { az ad signed-in-user show --query id -o tsv 2>$null } else { $null }
if (-not $me) {
    Warn "Couldn't read your user ID (signed in as a service principal?); skipping role and app registration checks."
} elseif ($subscription -and $failures.Count -eq 0) {
    $roleAdmin = @('Owner', 'User Access Administrator', 'Role Based Access Control Administrator')
    foreach ($sub in @($subscription) + ($scanned | Where-Object { $_ -ne $subscription })) {
        $roles = @(az role assignment list --assignee $me --scope "/subscriptions/$sub" --include-inherited --include-groups --query "[].roleDefinitionName" -o tsv 2>$null)
        $canAssign = [bool]($roles | Where-Object { $roleAdmin -contains $_ })
        $canDeploy = $roles -contains 'Owner' -or ($roles -contains 'Contributor' -and $canAssign)
        if ($sub -eq $subscription -and -not $canDeploy) {
            Fail "You need Owner (or Contributor plus User Access Administrator) on the deployment subscription $sub. Activate it in Privileged Identity Management if it's eligible."
        } elseif (-not $canAssign) {
            Fail "You can't assign roles on subscription $sub, so the scanner's read-only roles can't be granted there. Ask an Owner, or remove it from WAF_SUBSCRIPTION_IDS and grant access later with scripts/grant-scan-access.ps1."
        } else {
            Pass "Permissions on subscription $sub"
        }
    }

    $clientId = Get-AzdValue 'WAF_AUTH_CLIENT_ID'
    if ($clientId -and (az ad app show --id $clientId --query appId -o tsv 2>$null)) {
        Pass "Dashboard sign-in app registration exists ($clientId)"
    } else {
        $policy = az rest --method GET --uri 'https://graph.microsoft.com/v1.0/policies/authorizationPolicy' -o json 2>$null | ConvertFrom-Json
        $roles = @(az rest --method GET --uri 'https://graph.microsoft.com/v1.0/me/memberOf/microsoft.graph.directoryRole?$select=displayName' --query "value[].displayName" -o tsv 2>$null)
        $appRoles = @('Application Developer', 'Application Administrator', 'Cloud Application Administrator', 'Global Administrator')
        if ($roles | Where-Object { $appRoles -contains $_ }) { Pass "You can register applications ($(@($roles | Where-Object { $appRoles -contains $_ })[0]))" }
        elseif (-not $policy) { Warn "Couldn't read whether your tenant lets users register applications; the deployment creates one for dashboard sign-in." }
        elseif ($policy.defaultUserRolePermissions.allowedToCreateApps) { Pass "Users in this tenant can register applications" }
        else { Fail "Your tenant doesn't let users register applications. Get the Application Developer role, or have an admin create the app registration and run: azd env set WAF_AUTH_CLIENT_ID <app-id>" }
    }
}

# ---------- Resource providers ----------
$deployProviders = 'Microsoft.CognitiveServices', 'Microsoft.App', 'Microsoft.DocumentDB', 'Microsoft.ContainerRegistry', 'Microsoft.OperationalInsights', 'Microsoft.Insights', 'Microsoft.Network', 'Microsoft.ManagedIdentity', 'Microsoft.Storage'
$scanProviders = 'Microsoft.Advisor', 'Microsoft.Security', 'Microsoft.CostManagement'
if ($subscription -and $failures.Count -eq 0) {
    $targets = @{ $subscription = $deployProviders + $scanProviders }
    foreach ($sub in $scanned) { if (-not $targets.ContainsKey($sub)) { $targets[$sub] = $scanProviders } }
    foreach ($sub in $targets.Keys) {
        $registered = @(az provider list --subscription $sub --query "[?registrationState=='Registered'].namespace" -o tsv 2>$null)
        $missing = @($targets[$sub] | Where-Object { $registered -notcontains $_ })
        foreach ($namespace in $missing) { az provider register --namespace $namespace --subscription $sub --only-show-errors | Out-Null }
        if ($missing) { Pass "Registering $($missing -join ', ') on $sub (Advisor, Defender, and cost data can take a day to appear)" }
        else { Pass "Resource providers registered on $sub" }
    }

    # Container Apps environments in a virtual network need this Microsoft.Network feature on the deployment subscription.
    $feature = 'AllowBringYourOwnPublicIpAddress'
    $state = az feature show --namespace Microsoft.Network --name $feature --subscription $subscription --query properties.state -o tsv 2>$null
    if ($state -eq 'Registered') {
        Pass "Feature Microsoft.Network/$feature registered"
    } else {
        Write-Host "  ...    Registering feature Microsoft.Network/$feature (takes a minute or two)"
        az feature register --namespace Microsoft.Network --name $feature --subscription $subscription --only-show-errors | Out-Null
        for ($i = 0; $i -lt 30 -and $state -ne 'Registered'; $i++) {
            Start-Sleep -Seconds 20
            $state = az feature show --namespace Microsoft.Network --name $feature --subscription $subscription --query properties.state -o tsv 2>$null
        }
        if ($state -eq 'Registered') {
            az provider register --namespace Microsoft.Network --subscription $subscription --wait --only-show-errors | Out-Null
            Pass "Feature Microsoft.Network/$feature registered"
        } else {
            Fail "Feature Microsoft.Network/$feature is still '$state' on $subscription. Run the preflight again in a few minutes."
        }
    }
}

# ---------- Model quota ----------
if ($subscription -and $location -and $failures.Count -eq 0) {
    $deployments = Get-AzdValue 'AI_PROJECT_DEPLOYMENTS'
    if ($deployments) {
        $model = ($deployments -replace '\\+"', '"' | ConvertFrom-Json)[0]
        $modelName, $skuName, $capacity = $model.model.name, $model.sku.name, [int]$model.sku.capacity
    } else {
        $yaml = Get-Content (Join-Path $PSScriptRoot '..' 'azure.yaml') -Raw
        $block = ($yaml -split '(?m)^\s{4}ai-project:')[1]
        $modelName = [regex]::Match($block, '(?s)model:.*?name:\s*([^\s]+)').Groups[1].Value
        $skuName = [regex]::Match($block, '(?s)sku:.*?name:\s*([^\s]+)').Groups[1].Value
        $capacity = [int][regex]::Match($block, 'capacity:\s*(\d+)').Groups[1].Value
    }
    $aiAccount = Get-AzdValue 'AZURE_AI_ACCOUNT_NAME'
    $group = Get-AzdValue 'AZURE_FOUNDRY_RESOURCE_GROUP'
    $existing = if ($aiAccount -and $group) { az cognitiveservices account deployment show -n $aiAccount -g $group --deployment-name $modelName --subscription $subscription --query 'sku.capacity' -o tsv 2>$null } else { $null }
    if ($existing) {
        Pass "Model deployment $modelName exists ($existing K tokens per minute)"
    } else {
        $usage = az cognitiveservices usage list --location $location --subscription $subscription -o json 2>$null | ConvertFrom-Json |
            Where-Object { $_.name.value -eq "OpenAI.$skuName.$modelName" } | Select-Object -First 1
        if (-not $usage) {
            Fail "$modelName ($skuName) isn't offered in $location for this subscription. Choose another region with azd env set AZURE_LOCATION <region>."
        } elseif ($usage.limit - $usage.currentValue -lt $capacity) {
            $free = [int]($usage.limit - $usage.currentValue)
            Fail "Not enough $modelName quota in ${location}: $free K tokens per minute free, $capacity K needed. Lower capacity under ai-project in azure.yaml (first deployment) or request more quota at https://aka.ms/oai/quotaincrease."
        } else {
            Pass "Model quota: $capacity K of $([int]($usage.limit - $usage.currentValue)) K tokens per minute free for $modelName in $location"
        }
    }
}

if ($failures.Count) {
    Write-Host ""
    Write-Host "Preflight found $($failures.Count) problem(s). Fix them and run azd up again." -ForegroundColor Red
    exit 1
}
azd env set WAF_PREFLIGHT_PASSED true | Out-Null
Write-Host "Preflight checks passed."
