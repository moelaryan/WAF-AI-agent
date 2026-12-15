# Runs PSRule for Azure over compiled ARM templates and their parameter files in the current directory
# and writes compact JSON results. Called by waf/iac.py; the working directory must contain the templates.
param(
    [Parameter(Mandatory)][string]$Baseline,
    [Parameter(Mandatory)][string]$OutputPath
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

Import-Module PSRule.Rules.Azure -ErrorAction Stop
$option = New-PSRuleOption -Configuration @{ AZURE_PARAMETER_FILE_EXPANSION = $true } -NotProcessedWarning $false
$expansionErrors = @()
$records = Invoke-PSRule -InputPath '.' -Module PSRule.Rules.Azure -Baseline $Baseline -Option $option -Format File `
    -WarningAction SilentlyContinue -ErrorAction SilentlyContinue -ErrorVariable expansionErrors

$results = foreach ($r in $records) {
    $annotations = $r.Info.Annotations
    $pillar = if ($annotations -and $annotations['pillar']) { $annotations['pillar'] } else { $r.Tag['Azure.WAF/pillar'] }
    $source = @($r.Source) | Where-Object { $_.Type -eq 'Template' } | Select-Object -First 1
    if (-not $source) { $source = @($r.Source) | Select-Object -First 1 }
    $info = $r.TargetObject._PSRule
    $reasons = @($r.Detail.Reason | ForEach-Object {
        $message = $_.Message
        if ($message -match '\{\d\}' -and $_.Args) { $message = [string]::Format($_.Text, [object[]]$_.Args) }
        $message
    } | Where-Object { $_ -and $_ -notmatch '\{\d\}' })
    if (-not $reasons) { $reasons = @($r.Reason | Where-Object { $_ -notmatch '\{\d\}' }) }
    [pscustomobject]@{
        rule           = $r.RuleName
        outcome        = $r.Outcome.ToString()
        target_name    = $r.TargetName
        target_type    = $r.TargetType
        synopsis       = $r.Info.Synopsis
        recommendation = $r.Info.Recommendation
        reasons        = @($reasons | Where-Object { $_ })
        pillar         = $pillar
        severity       = if ($annotations) { $annotations['severity'] } else { $null }
        docs           = if ($annotations) { $annotations['online version'] } else { $null }
        file           = if ($source) { $source.File } elseif ($info) { $info.File } else { $null }
        line           = if ($source) { $source.Line } else { $null }
        path           = if ($info) { $info.Path } else { $null }
    }
}

$psrule = Get-Module PSRule | Select-Object -First 1
$azure = Get-Module PSRule.Rules.Azure | Select-Object -First 1
@{
    meta    = @{ psrule = "$($psrule.Version)"; psrule_rules_azure = "$($azure.Version)" }
    results = @($results)
    # Keep template expansion failures; drop unrelated non-terminating errors from module loading.
    errors  = @($expansionErrors | ForEach-Object { $_.Exception.Message } | Where-Object { $_ -match 'expand|template|parameter' })
} | ConvertTo-Json -Depth 6 -Compress | Set-Content -LiteralPath $OutputPath -Encoding utf8NoBOM
