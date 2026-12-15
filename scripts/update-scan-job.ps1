# azd postdeploy hook (dashboard service): run the scheduled scan job on the image azd just deployed.
$ErrorActionPreference = 'Stop'

function Get-AzdValue([string]$name) {
    $line = azd env get-values | Where-Object { $_ -like "$name=*" } | Select-Object -First 1
    if ($line) { return $line.Substring($name.Length + 1).Trim('"') }
    return ''
}

$group = Get-AzdValue 'AZURE_RESOURCE_GROUP'
$app = Get-AzdValue 'WAF_DASHBOARD_NAME'
$job = Get-AzdValue 'WAF_SCAN_JOB_NAME'
$image = az containerapp show -g $group -n $app --query "properties.template.containers[0].image" -o tsv
az containerapp job update -g $group -n $job --image $image --only-show-errors | Out-Null
Write-Host "Scheduled scan job $job now runs $image"
