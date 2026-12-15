// Contoso web app: a deliberately imperfect sample for the Well-Architected IaC review.
// Don't deploy it; it shows common reliability, security, cost, operations, and performance gaps.
targetScope = 'resourceGroup'

@description('Azure region for all resources.')
param location string = resourceGroup().location

@description('Short application name used in resource names.')
@minLength(3)
@maxLength(12)
param appName string

@description('SQL administrator password.')
@secure()
param sqlAdminPassword string

var suffix = uniqueString(resourceGroup().id)

resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: 'st${appName}${suffix}'
  location: location
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: {
    allowBlobPublicAccess: true
    minimumTlsVersion: 'TLS1_0'
    supportsHttpsTrafficOnly: false
  }
}

resource plan 'Microsoft.Web/serverfarms@2023-12-01' = {
  name: 'plan-${appName}'
  location: location
  sku: { name: 'S1', capacity: 1 }
  properties: { reserved: true }
}

resource site 'Microsoft.Web/sites@2023-12-01' = {
  name: 'app-${appName}-${suffix}'
  location: location
  properties: {
    serverFarmId: plan.id
    httpsOnly: false
    siteConfig: {
      linuxFxVersion: 'NODE|18-lts'
      ftpsState: 'AllAllowed'
      appSettings: [
        { name: 'STORAGE_ACCOUNT', value: storage.name }
      ]
    }
  }
}

module sql 'modules/sql.bicep' = {
  name: 'sql'
  params: {
    location: location
    appName: appName
    adminPassword: sqlAdminPassword
  }
}

module vault 'modules/keyvault.bicep' = {
  name: 'keyvault'
  params: {
    location: location
    appName: appName
  }
}

output siteUrl string = 'http://${site.properties.defaultHostName}'
