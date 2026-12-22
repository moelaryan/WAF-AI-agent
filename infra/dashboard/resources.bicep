// Resource-group resources for the dashboard layer.
//
// Data services in this subscription must stay private, so Cosmos DB is reachable only through a private
// endpoint in the dashboard's virtual network. The dashboard owns the data; the hosted agent reads and
// writes it through the dashboard's API with its Entra identity.
param environmentName string
param location string
param subscriptionIdsToScan string
param logAnalyticsWorkspaceId string
param appInsightsResourceId string = ''
param aiAccountName string
param aiProjectName string
param agentEndpoint string
param agentPrincipalId string
param agentClientId string
param authClientId string
param allowedPrincipalId string
@description('Comma-separated object IDs of teammates who may use the dashboard and the MCP server.')
param allowedUserIds string = ''
@description('Comma-separated Entra security group IDs whose members may use the dashboard and the MCP server.')
param allowedGroupIds string = ''
param scanSchedule string
@description('Image deployed by azd (SERVICE_DASHBOARD_IMAGE_NAME); keeps re-provisioning from resetting the app.')
param dashboardImage string = ''
param vnetAddressPrefix string = '10.40.0.0/16'
param appsSubnetPrefix string = '10.40.0.0/23'
param privateEndpointSubnetPrefix string = '10.40.2.0/27'

var token = uniqueString(subscription().id, resourceGroup().id, environmentName)
var tags = { 'azd-env-name': environmentName }
var cosmosDataContributor = '00000000-0000-0000-0000-000000000002'
var acrPull = '7f951dda-4ed3-4680-a7ca-43fe172d538d'
var foundryAgentConsumer = 'eed3b665-ab3a-47b6-8f48-c9382fb1dad6'
var foundryUser = '53ca6127-db72-4b80-b1b0-d745d6d5456d'
var reader = 'acdd72a7-3385-48ef-bd42-f606fba81ae7'
var privilegedMonitoringDataReader = 'dbc9c667-e97f-4491-aee6-90b9cf960190'
var placeholderImage = 'mcr.microsoft.com/azuredocs/containerapps-helloworld:latest'
var image = empty(dashboardImage) ? placeholderImage : dashboardImage
var azureCliAppId = '04b07795-8ddb-461a-bbee-02f9e1bf7b46'
// Visual Studio Code's Microsoft sign-in, used by GitHub Copilot for the remote MCP server.
var vscodeAppId = 'aebc6443-996d-45c2-90f0-388ff96faa56'
// Principals allowed through dashboard sign-in: the owner (browser) and the hosted agent (API calls).
var allowedPrincipals = filter([ allowedPrincipalId, agentPrincipalId ], id => !empty(id))
// Teammates: users by object ID, and members of security groups (the app registration emits group claims).
var teamUsers = filter(map(split(allowedUserIds, ','), id => toLower(trim(id))), id => !empty(id))
var teamGroups = filter(map(split(allowedGroupIds, ','), id => toLower(trim(id))), id => !empty(id))
var mcpUsers = filter(union([ toLower(allowedPrincipalId) ], teamUsers), id => !empty(id))

resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'id-waf-dashboard-${token}'
  location: location
  tags: tags
}

// ---------- Network ----------

resource vnet 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: 'vnet-waf-${token}'
  location: location
  tags: tags
  properties: {
    addressSpace: { addressPrefixes: [ vnetAddressPrefix ] }
    subnets: [
      {
        name: 'snet-apps'
        properties: {
          addressPrefix: appsSubnetPrefix
          delegations: [ { name: 'containerapps', properties: { serviceName: 'Microsoft.App/environments' } } ]
        }
      }
      {
        name: 'snet-private-endpoints'
        properties: {
          addressPrefix: privateEndpointSubnetPrefix
          privateEndpointNetworkPolicies: 'Disabled'
        }
      }
    ]
  }
}

resource cosmosDns 'Microsoft.Network/privateDnsZones@2024-06-01' = {
  name: 'privatelink.documents.azure.com'
  location: 'global'
  tags: tags
}

resource cosmosDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
  parent: cosmosDns
  name: 'link-${vnet.name}'
  location: 'global'
  properties: {
    registrationEnabled: false
    virtualNetwork: { id: vnet.id }
  }
}

// ---------- Container registry (images are built remotely with ACR Tasks) ----------

resource registry 'Microsoft.ContainerRegistry/registries@2023-07-01' = {
  name: 'crwaf${token}'
  location: location
  tags: tags
  sku: { name: 'Basic' }
  properties: {
    adminUserEnabled: false
  }
}

resource registryPull 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(registry.id, identity.id, acrPull)
  scope: registry
  properties: {
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', acrPull)
  }
}

// ---------- Cosmos DB: private store for scans, the goal profile, and remediation ----------

resource cosmos 'Microsoft.DocumentDB/databaseAccounts@2024-11-15' = {
  name: 'cosmos-waf-${token}'
  location: location
  tags: tags
  kind: 'GlobalDocumentDB'
  properties: {
    databaseAccountOfferType: 'Standard'
    capabilities: [ { name: 'EnableServerless' } ]
    consistencyPolicy: { defaultConsistencyLevel: 'Session' }
    locations: [ { locationName: location, failoverPriority: 0, isZoneRedundant: false } ]
    disableLocalAuth: true
    disableKeyBasedMetadataWriteAccess: true
    minimalTlsVersion: 'Tls12'
    publicNetworkAccess: 'Disabled'
  }
}

resource database 'Microsoft.DocumentDB/databaseAccounts/sqlDatabases@2024-11-15' = {
  parent: cosmos
  name: 'waf'
  properties: { resource: { id: 'waf' } }
}

resource container 'Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers@2024-11-15' = {
  parent: database
  name: 'waf'
  properties: {
    resource: {
      id: 'waf'
      partitionKey: { paths: [ '/pk' ], kind: 'Hash', version: 2 }
      defaultTtl: -1 // TTL on, set per item: scans expire after 30 days, scan history after 180.
    }
  }
}

resource cosmosAccess 'Microsoft.DocumentDB/databaseAccounts/sqlRoleAssignments@2024-11-15' = {
  parent: cosmos
  name: guid(cosmos.id, identity.id, cosmosDataContributor)
  properties: {
    principalId: identity.properties.principalId
    roleDefinitionId: '${cosmos.id}/sqlRoleDefinitions/${cosmosDataContributor}'
    scope: cosmos.id
  }
}

resource cosmosEndpoint 'Microsoft.Network/privateEndpoints@2024-05-01' = {
  name: 'pe-${cosmos.name}'
  location: location
  tags: tags
  properties: {
    subnet: { id: '${vnet.id}/subnets/snet-private-endpoints' }
    privateLinkServiceConnections: [
      { name: 'cosmos', properties: { privateLinkServiceId: cosmos.id, groupIds: [ 'Sql' ] } }
    ]
  }
}

resource cosmosEndpointDns 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2024-05-01' = {
  parent: cosmosEndpoint
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [ { name: 'cosmos', properties: { privateDnsZoneId: cosmosDns.id } } ]
  }
}

// ---------- Foundry: let the dashboard call the hosted agent ----------

resource aiAccount 'Microsoft.CognitiveServices/accounts@2025-06-01' existing = {
  name: aiAccountName
}

resource aiProject 'Microsoft.CognitiveServices/accounts/projects@2025-06-01' existing = {
  parent: aiAccount
  name: aiProjectName
}

resource agentAccess 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(aiProject.id, identity.id, foundryAgentConsumer)
  scope: aiProject
  properties: {
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', foundryAgentConsumer)
  }
}

// Evaluation roles, per https://learn.microsoft.com/azure/foundry/observability/how-to/evaluation-permissions.
// Model inference needs Foundry User at account scope: the project identity runs continuous evaluation,
// and the owner's identity runs batch evaluations and their LLM judges.
resource projectModelAccess 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(aiAccount.id, aiProject.id, foundryUser)
  scope: aiAccount
  properties: {
    principalId: aiProject.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', foundryUser)
  }
}

resource ownerModelAccess 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (!empty(allowedPrincipalId)) {
  name: guid(aiAccount.id, allowedPrincipalId, foundryUser)
  scope: aiAccount
  properties: {
    principalId: allowedPrincipalId
    principalType: 'User'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', foundryUser)
  }
}

// Some LLM judges (custom prompt evaluators, task adherence) call the model as the account's identity;
// without this role they fail with "Principal does not have access to API/Operation".
resource accountModelAccess 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(aiAccount.id, foundryUser)
  scope: aiAccount
  properties: {
    principalId: aiAccount.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', foundryUser)
  }
}

// Trace evaluation queries Application Insights in resource context; agent message content is in protected tables.
resource appInsights 'Microsoft.Insights/components@2020-02-02' existing = if (!empty(appInsightsResourceId)) {
  name: last(split(appInsightsResourceId, '/'))
}

resource projectTraceAccess 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for roleId in [ reader, privilegedMonitoringDataReader ]: if (!empty(appInsightsResourceId)) {
  name: guid(appInsightsResourceId, aiProject.id, roleId)
  scope: appInsights
  properties: {
    principalId: aiProject.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roleId)
  }
}]
// ---------- Container Apps environment (in the VNet), dashboard, and scheduled scan job ----------

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: last(split(logAnalyticsWorkspaceId, '/'))
}

resource environment 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: 'cae-waf-${token}'
  location: location
  tags: tags
  properties: {
    vnetConfiguration: {
      infrastructureSubnetId: '${vnet.id}/subnets/snet-apps'
      internal: false
    }
    workloadProfiles: [ { name: 'Consumption', workloadProfileType: 'Consumption' } ]
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: workspace.properties.customerId
        sharedKey: workspace.listKeys().primarySharedKey
      }
    }
  }
}

var sharedEnv = [
  { name: 'AZURE_CLIENT_ID', value: identity.properties.clientId }
  { name: 'WAF_COSMOS_ENDPOINT', value: cosmos.properties.documentEndpoint }
  { name: 'WAF_COSMOS_DATABASE', value: 'waf' }
  { name: 'WAF_COSMOS_CONTAINER', value: 'waf' }
  { name: 'WAF_SUBSCRIPTION_IDS', value: subscriptionIdsToScan }
]

resource dashboard 'Microsoft.App/containerApps@2024-03-01' = {
  name: 'ca-waf-dashboard-${token}'
  location: location
  tags: union(tags, { 'azd-service-name': 'dashboard' })
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${identity.id}': {} }
  }
  dependsOn: [ registryPull, cosmosEndpointDns, cosmosDnsLink ]
  properties: {
    managedEnvironmentId: environment.id
    workloadProfileName: 'Consumption'
    configuration: {
      ingress: {
        external: true
        targetPort: 8000
        transport: 'auto'
        allowInsecure: false
      }
      registries: [ { server: registry.properties.loginServer, identity: identity.id } ]
    }
    template: {
      containers: [
        {
          name: 'dashboard'
          image: image
          resources: { cpu: json('0.5'), memory: '1Gi' }
          env: concat(sharedEnv, [
            { name: 'WAF_AGENT_ENDPOINT', value: agentEndpoint }
            // Defense in depth: the app rejects requests that didn't pass Container Apps sign-in.
            { name: 'WAF_REQUIRE_AUTH', value: 'true' }
            // Only these principals may use the store API that the hosted agent calls.
            { name: 'WAF_STORE_PRINCIPALS', value: join(allowedPrincipals, ',') }
            // Identities whose read access the Scan scope page checks.
            { name: 'WAF_DASHBOARD_PRINCIPAL_ID', value: identity.properties.principalId }
            { name: 'WAF_AGENT_PRINCIPAL_ID', value: agentPrincipalId }
            // Token checks for the MCP endpoint (/mcp): the tenant, the dashboard API, and who may use it.
            { name: 'WAF_TENANT_ID', value: tenant().tenantId }
            { name: 'WAF_AUTH_CLIENT_ID', value: authClientId }
            { name: 'WAF_MCP_PRINCIPALS', value: join(mcpUsers, ',') }
            { name: 'WAF_MCP_GROUPS', value: join(teamGroups, ',') }
          ])
          probes: [
            { type: 'Liveness', httpGet: { path: '/healthz', port: 8000 }, periodSeconds: 30 }
          ]
        }
      ]
      // The agent stores data through this app, so keep one replica warm. One replica also keeps
      // in-memory scan and remediation job status consistent.
      scale: { minReplicas: 1, maxReplicas: 1 }
    }
  }
}

resource auth 'Microsoft.App/containerApps/authConfigs@2024-03-01' = if (!empty(authClientId)) {
  parent: dashboard
  name: 'current'
  properties: {
    platform: { enabled: true }
    globalValidation: {
      unauthenticatedClientAction: 'RedirectToLoginPage'
      redirectToProvider: 'azureactivedirectory'
      // The MCP endpoint validates bearer tokens in the app and must answer 401 with its metadata, not redirect.
      excludedPaths: [ '/healthz', '/mcp', '/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/mcp' ]
    }
    identityProviders: {
      azureActiveDirectory: {
        enabled: true
        registration: {
          clientId: authClientId
          openIdIssuer: '${az.environment().authentication.loginEndpoint}${tenant().tenantId}/v2.0'
        }
        validation: {
          // Browser sign-in (ID token) and API calls (v2 access token for api://<client-id>) both use the client ID as audience.
          allowedAudiences: [ authClientId, 'api://${authClientId}' ]
          defaultAuthorizationPolicy: {
            // Client apps whose access tokens are accepted: the dashboard itself, Azure CLI (local
            // development), and the hosted agent's identity. Principals further limit who may call.
            allowedApplications: filter([ authClientId, azureCliAppId, vscodeAppId, agentClientId ], id => !empty(id))
            // An empty groups list makes the sign-in callback fail (HTTP 500), so send it only when groups are configured.
            allowedPrincipals: empty(teamGroups)
              ? { identities: union(allowedPrincipals, teamUsers) }
              : { identities: union(allowedPrincipals, teamUsers), groups: teamGroups }
          }
        }
      }
    }
  }
}

resource scanJob 'Microsoft.App/jobs@2024-03-01' = {
  name: 'caj-waf-scan-${token}'
  location: location
  tags: tags
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${identity.id}': {} }
  }
  dependsOn: [ registryPull, cosmosEndpointDns, cosmosDnsLink ]
  properties: {
    environmentId: environment.id
    workloadProfileName: 'Consumption'
    configuration: {
      triggerType: 'Schedule'
      scheduleTriggerConfig: { cronExpression: scanSchedule, parallelism: 1, replicaCompletionCount: 1 }
      replicaTimeout: 1800
      replicaRetryLimit: 1
      registries: [ { server: registry.properties.loginServer, identity: identity.id } ]
    }
    template: {
      containers: [
        {
          name: 'scan'
          // Same image as the dashboard; scripts/update-scan-job.ps1 also updates it after each deploy.
          image: image
          command: [ 'python', '-m', 'waf.cli', 'scan' ]
          resources: { cpu: json('0.5'), memory: '1Gi' }
          env: sharedEnv
        }
      ]
    }
  }
}

output identityPrincipalId string = identity.properties.principalId
output registryLoginServer string = registry.properties.loginServer
output cosmosEndpoint string = cosmos.properties.documentEndpoint
output dashboardUrl string = 'https://${dashboard.properties.configuration.ingress.fqdn}'
output dashboardName string = dashboard.name
output scanJobName string = scanJob.name
