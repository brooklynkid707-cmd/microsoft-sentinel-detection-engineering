// Tenant-scoped: route Entra ID sign-in and audit logs to the Sentinel workspace.
//
// This cannot live in main.bicep because Microsoft.AADIAM/diagnosticSettings is a
// tenant-level resource. Deploy it once per tenant with a Global Administrator /
// Security Administrator account that also has Contributor on the workspace:
//
//   az deployment tenant create --location eastus -f deploy/entra-diagnostics.bicep \
//     -p workspaceResourceId=/subscriptions/<sub>/resourceGroups/rg-sentinel/providers/Microsoft.OperationalInsights/workspaces/law-sentinel-lab
//
// Requires an Entra ID P1/P2 licence for SignInLogs export.
targetScope = 'tenant'

@description('Resource id of the Log Analytics workspace that hosts Sentinel.')
param workspaceResourceId string

@description('Name of the diagnostic setting.')
param settingName string = 'sentinel-entra-logs'

resource entraDiagnostics 'Microsoft.AADIAM/diagnosticSettings@2017-04-01-preview' = {
  name: settingName
  properties: {
    workspaceId: workspaceResourceId
    logs: [
      { category: 'AuditLogs', enabled: true, retentionPolicy: { enabled: false, days: 0 } }
      { category: 'SignInLogs', enabled: true, retentionPolicy: { enabled: false, days: 0 } }
      { category: 'NonInteractiveUserSignInLogs', enabled: true, retentionPolicy: { enabled: false, days: 0 } }
      { category: 'ServicePrincipalSignInLogs', enabled: true, retentionPolicy: { enabled: false, days: 0 } }
      { category: 'ManagedIdentitySignInLogs', enabled: false, retentionPolicy: { enabled: false, days: 0 } }
      { category: 'ProvisioningLogs', enabled: false, retentionPolicy: { enabled: false, days: 0 } }
      { category: 'RiskyUsers', enabled: true, retentionPolicy: { enabled: false, days: 0 } }
      { category: 'UserRiskEvents', enabled: true, retentionPolicy: { enabled: false, days: 0 } }
    ]
  }
}

output diagnosticSettingName string = entraDiagnostics.name
