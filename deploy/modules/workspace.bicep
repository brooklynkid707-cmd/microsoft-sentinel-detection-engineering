// Log Analytics workspace with Microsoft Sentinel enabled.
param workspaceName string
param location string
param retentionInDays int
param dailyQuotaGb int
param tags object

resource law 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: workspaceName
  location: location
  tags: tags
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: retentionInDays
    workspaceCapping: {
      dailyQuotaGb: dailyQuotaGb
    }
    features: {
      enableLogAccessUsingOnlyResourcePermissions: true
    }
    publicNetworkAccessForIngestion: 'Enabled'
    publicNetworkAccessForQuery: 'Enabled'
  }
}

// The SecurityInsights solution resource is what "enables Sentinel" on a workspace.
resource sentinel 'Microsoft.OperationsManagement/solutions@2015-11-01-preview' = {
  name: 'SecurityInsights(${law.name})'
  location: location
  tags: tags
  plan: {
    name: 'SecurityInsights(${law.name})'
    product: 'OMSGallery/SecurityInsights'
    publisher: 'Microsoft'
    promotionCode: ''
  }
  properties: {
    workspaceResourceId: law.id
  }
}

// Onboarding state turns on the new Sentinel experience (incidents, automation, UEBA settings).
resource onboarding 'Microsoft.SecurityInsights/onboardingStates@2023-02-01' = {
  scope: law
  name: 'default'
  properties: {
    customerManagedKey: false
  }
  dependsOn: [sentinel]
}

output workspaceId string = law.id
output customerId string = law.properties.customerId
