// Microsoft Sentinel detection-engineering-as-code: resource-group scoped entry point.
//
// Deploys, in order:
//   1. Log Analytics workspace + Sentinel onboarding          (modules/workspace.bicep)
//   2. Data Collection Rule for Windows Security Events (AMA) (modules/dcr.bicep)
//   3. Entra ID (sign-in / audit) data connector               (modules/connectors.bicep)
//   4. Every scheduled analytics rule from generated/rules-array.json
//      (modules/analytics-rules.bicep) - produced by tools/yaml_to_arm.py
//   5. Every hunting query from generated/hunting-array.json   (modules/hunting-queries.bicep)
//
//   az deployment group create -g rg-sentinel -f deploy/main.bicep \
//     -p workspaceName=law-sentinel-lab location=eastus
targetScope = 'resourceGroup'

@description('Name of the Log Analytics workspace that hosts Sentinel.')
@minLength(4)
@maxLength(63)
param workspaceName string

@description('Azure region for all resources.')
param location string = resourceGroup().location

@description('Interactive retention in days (Sentinel includes 90 free).')
@minValue(30)
@maxValue(730)
param retentionInDays int = 90

@description('Daily ingestion cap in GB; -1 disables the cap. Keep a cap on lab workspaces.')
param dailyQuotaGb int = 2

@description('Deploy the AMA Data Collection Rule for Windows Security Events.')
param deployDcr bool = true

@description('Windows Security Events collection tier: Minimal, Common, or All. Used to build the xPath filter.')
@allowed(['Minimal', 'Common', 'All'])
param securityEventsTier string = 'Common'

@description('Deploy the Entra ID data connector (needs the tenant diagnostic setting as well - see docs/data-connectors.md).')
param deployEntraConnector bool = true

@description('Deploy the analytics rules from generated/rules-array.json.')
param deployAnalyticsRules bool = true

@description('Deploy the hunting queries from generated/hunting-array.json.')
param deployHuntingQueries bool = true

@description('Tags applied to every resource.')
param tags object = {
  project: 'microsoft-sentinel-detection-engineering'
  environment: 'lab'
}

module workspace 'modules/workspace.bicep' = {
  name: 'sentinel-workspace'
  params: {
    workspaceName: workspaceName
    location: location
    retentionInDays: retentionInDays
    dailyQuotaGb: dailyQuotaGb
    tags: tags
  }
}

module dcr 'modules/dcr.bicep' = if (deployDcr) {
  name: 'dcr-windows-security-events'
  params: {
    dcrName: 'dcr-${workspaceName}-security-events'
    location: location
    workspaceResourceId: workspace.outputs.workspaceId
    tier: securityEventsTier
    tags: tags
  }
}

module connectors 'modules/connectors.bicep' = if (deployEntraConnector) {
  name: 'sentinel-data-connectors'
  params: {
    workspaceName: workspaceName
    tenantId: subscription().tenantId
  }
  dependsOn: [workspace]
}

module analyticsRules 'modules/analytics-rules.bicep' = if (deployAnalyticsRules) {
  name: 'sentinel-analytics-rules'
  params: {
    workspaceName: workspaceName
  }
  dependsOn: [workspace]
}

module huntingQueries 'modules/hunting-queries.bicep' = if (deployHuntingQueries) {
  name: 'sentinel-hunting-queries'
  params: {
    workspaceName: workspaceName
  }
  dependsOn: [workspace]
}

output workspaceId string = workspace.outputs.workspaceId
output workspaceCustomerId string = workspace.outputs.customerId
output dcrId string = deployDcr ? dcr.outputs.dcrId : ''
output analyticsRuleCount int = deployAnalyticsRules ? analyticsRules.outputs.ruleCount : 0
output huntingQueryCount int = deployHuntingQueries ? huntingQueries.outputs.queryCount : 0
