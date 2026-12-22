// Dashboard layer: Cosmos DB (shared store), Container Apps dashboard and daily scan job, registry,
// identity, and role assignments. Deployed after the Foundry layer; reads its outputs from azd env.
targetScope = 'subscription'

@minLength(1)
param environmentName string
@minLength(1)
param location string
@description('Resource group created by the Foundry layer.')
param resourceGroupName string
@description('Comma-separated subscription IDs the dashboard and scheduled job scan (read-only).')
param subscriptionIdsToScan string
param logAnalyticsWorkspaceId string
@description('Application Insights component of the Foundry project; continuous evaluation reads agent traces from it.')
param appInsightsResourceId string = ''
param aiAccountName string
param aiProjectName string
@description('Hosted agent Responses endpoint; empty until the agent is first deployed.')
param agentEndpoint string = ''
@description('Hosted agent identity; allowed to call the dashboard store API. Empty until the agent is first deployed.')
param agentPrincipalId string = ''
@description('Client ID of the hosted agent identity, accepted as a calling application.')
param agentClientId string = ''
@description('Entra app registration (client) ID for dashboard sign-in. Created by scripts/setup-dashboard-auth.ps1.')
param authClientId string = ''
@description('Object ID of the user allowed to sign in to the dashboard (and call its API for local development).')
param allowedPrincipalId string = ''
@description('Comma-separated object IDs of teammates who may use the dashboard and the MCP server.')
param allowedUserIds string = ''
@description('Comma-separated Entra security group IDs whose members may use the dashboard and the MCP server.')
param allowedGroupIds string = ''
@description('Daily scan schedule (UTC cron).')
param scanSchedule string = '0 6 * * *'
@description('Image deployed by azd; empty before the first deploy.')
param dashboardImage string = ''

var subscriptionIds = filter(map(split(subscriptionIdsToScan, ','), id => trim(id)), id => !empty(id))
// Read-only roles for scanning: Reader, Security Reader, Cost Management Reader.
var scanRoles = [
  'acdd72a7-3385-48ef-bd42-f606fba81ae7'
  '39bc4728-0917-49c7-9d2c-d95423bc2eb4'
  '72fafb9e-0641-4937-9268-a91bfd8191a3'
]

resource rg 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: resourceGroupName
}

module resources 'resources.bicep' = {
  name: 'waf-dashboard-resources'
  scope: rg
  params: {
    environmentName: environmentName
    location: location
    subscriptionIdsToScan: join(subscriptionIds, ',')
    logAnalyticsWorkspaceId: logAnalyticsWorkspaceId
    appInsightsResourceId: appInsightsResourceId
    aiAccountName: aiAccountName
    aiProjectName: aiProjectName
    agentEndpoint: agentEndpoint
    agentPrincipalId: agentPrincipalId
    agentClientId: agentClientId
    authClientId: authClientId
    allowedPrincipalId: allowedPrincipalId
    allowedUserIds: allowedUserIds
    allowedGroupIds: allowedGroupIds
    scanSchedule: scanSchedule
    dashboardImage: dashboardImage
  }
}

module scanAccess 'scan-access.bicep' = [for subscriptionId in subscriptionIds: {
  name: 'waf-scan-access-${uniqueString(subscriptionId, environmentName)}'
  scope: subscription(subscriptionId)
  params: {
    principalId: resources.outputs.identityPrincipalId
    roleIds: scanRoles
  }
}]

// The hosted agent scans and reads live configuration with its own identity, so it gets the same roles.
module agentScanAccess 'scan-access.bicep' = [for subscriptionId in (empty(agentPrincipalId) ? [] : subscriptionIds): {
  name: 'waf-agent-access-${uniqueString(subscriptionId, environmentName)}'
  scope: subscription(subscriptionId)
  params: {
    principalId: agentPrincipalId
    roleIds: scanRoles
  }
}]

output WAF_REGISTRY_ENDPOINT string = resources.outputs.registryLoginServer
// azd deploys the dashboard container app into this resource group.
output AZURE_RESOURCE_GROUP string = resourceGroupName
output WAF_COSMOS_ENDPOINT string = resources.outputs.cosmosEndpoint
output WAF_DASHBOARD_URL string = resources.outputs.dashboardUrl
output WAF_MCP_URL string = '${resources.outputs.dashboardUrl}/mcp'
output WAF_DASHBOARD_NAME string = resources.outputs.dashboardName
output WAF_SCAN_JOB_NAME string = resources.outputs.scanJobName
output WAF_DASHBOARD_IDENTITY_PRINCIPAL_ID string = resources.outputs.identityPrincipalId
