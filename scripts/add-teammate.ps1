# Let teammates use this deployment's dashboard and MCP server (GitHub Copilot). Adds users by sign-in name,
# email, or object ID, and Entra security groups by name or object ID, to the azd environment, then
# re-provisions the dashboard so sign-in admits them.
#   pwsh ./scripts/add-teammate.ps1 -User alice@contoso.com,bob@contoso.com -Group "WAF reviewers"
#   pwsh ./scripts/add-teammate.ps1 -User colleague@microsoft.com -Invite   # invites a guest from another tenant
#   pwsh ./scripts/add-teammate.ps1 -User alice@contoso.com -Remove
# Teammates must be users (members or guests) of the deployment's tenant. Group members are admitted through the
# group claim in their sign-in token; users in more than 200 groups don't get that claim, so add them as users.
param(
    [string[]]$User = @(),
    [string[]]$Group = @(),
    [switch]$Invite,
    [switch]$Remove,
    [switch]$NoProvision
)
$ErrorActionPreference = 'Stop'

function Split-List([string[]]$values) { @($values | ForEach-Object { $_ -split '[,;]+' } | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
function Get-AzdValue([string]$name) {
    $line = azd env get-values | Where-Object { $_ -like "$name=*" } | Select-Object -First 1
    if ($line) { return $line.Substring($name.Length + 1).Trim('"') }
    return ''
}
$guid = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'

function Resolve-User([string]$name) {
    if ($name -match $guid) { return $name.ToLower() }
    $id = az ad user show --id $name --query id -o tsv 2>$null
    if (-not $id) { $id = az ad user list --filter "mail eq '$($name -replace "'", "''")'" --query '[0].id' -o tsv 2>$null }
    if ($id) { return $id.ToLower() }
    if (-not $Invite) { throw "No user $name in this tenant. Add -Invite to invite them as a guest." }
    $redirect = Get-AzdValue 'WAF_DASHBOARD_URL'
    if (-not $redirect) { $redirect = 'https://myapps.microsoft.com' }
    $body = @{ invitedUserEmailAddress = $name; inviteRedirectUrl = $redirect; sendInvitationMessage = $true } | ConvertTo-Json -Compress
    $file = New-TemporaryFile
    try {
        Set-Content $file $body
        $id = az rest --method POST --uri 'https://graph.microsoft.com/v1.0/invitations' --headers 'Content-Type=application/json' --body "@$file" --query 'invitedUser.id' -o tsv
    } finally {
        Remove-Item $file -ErrorAction SilentlyContinue
    }
    if (-not $id) { throw "Couldn't invite $name. Your tenant may restrict guest invitations to admins or the Guest Inviter role." }
    Write-Host "Invited $name as a guest; they accept the email invitation before signing in."
    return $id.ToLower()
}

function Resolve-Group([string]$name) {
    if ($name -match $guid) { return $name.ToLower() }
    $id = az ad group show --group $name --query id -o tsv 2>$null
    if (-not $id) { throw "No group $name in this tenant." }
    return $id.ToLower()
}

function Update-List([string]$setting, [string[]]$ids) {
    $current = @((Get-AzdValue $setting) -split ',' | Where-Object { $_ })
    $updated = if ($Remove) { @($current | Where-Object { $ids -notcontains $_ }) } else { @($current + $ids | Select-Object -Unique) }
    azd env set $setting ($updated -join ',') | Out-Null
    Write-Host "$setting now has $($updated.Count) entr$(if ($updated.Count -eq 1) { 'y' } else { 'ies' })"
}

$users = @(Split-List $User | ForEach-Object { Resolve-User $_ })
$groups = @(Split-List $Group | ForEach-Object { Resolve-Group $_ })
if (-not $users -and -not $groups) { throw "Pass -User and/or -Group." }
if ($users) { Update-List 'WAF_ALLOWED_USER_IDS' $users }
if ($groups) { Update-List 'WAF_ALLOWED_GROUP_IDS' $groups }

if ($NoProvision) {
    Write-Host "Run azd provision dashboard to apply."
    return
}
# The preprovision hook turns on group claims in the app registration when groups are configured.
azd provision dashboard --no-prompt
if ($LASTEXITCODE) { throw "azd provision dashboard failed." }
Write-Host ""
Write-Host "Share with your teammates:"
Write-Host "  Dashboard:  $(Get-AzdValue 'WAF_DASHBOARD_URL')"
Write-Host "  MCP server: $(Get-AzdValue 'WAF_MCP_URL')  (add it to VS Code with MCP: Add Server > HTTP)"
