@description('Azure region.')
param location string

@description('Short application name.')
param appName string

@description('SQL administrator password.')
@secure()
param adminPassword string

resource server 'Microsoft.Sql/servers@2023-08-01-preview' = {
  name: 'sql-${appName}-${uniqueString(resourceGroup().id)}'
  location: location
  properties: {
    administratorLogin: 'sqladmin'
    administratorLoginPassword: adminPassword
    publicNetworkAccess: 'Enabled'
  }
}

resource allowAll 'Microsoft.Sql/servers/firewallRules@2023-08-01-preview' = {
  parent: server
  name: 'AllowAll'
  properties: {
    startIpAddress: '0.0.0.0'
    endIpAddress: '255.255.255.255'
  }
}

resource database 'Microsoft.Sql/servers/databases@2023-08-01-preview' = {
  parent: server
  name: 'orders'
  location: location
  sku: { name: 'S0', tier: 'Standard' }
  properties: {
    zoneRedundant: false
  }
}
