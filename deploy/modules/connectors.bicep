// Sentinel data connectors that can be expressed as resources.
//
// Entra ID (SigninLogs / AuditLogs) has two halves:
//   1. this connector resource, which registers the connector in Sentinel
//   2. a tenant-level diagnostic setting (Microsoft.AADIAM/diagnosticSettings)
//      that actually routes the logs to the workspace - see ../entra-diagnostics.bicep
// Windows Security Events via AMA is configured entirely by the DCR (modules/dcr.bicep);
// Sentinel shows it as connected once SecurityEvent rows arrive.
param workspaceName string
param tenantId string

resource law 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}

resource entraConnector 'Microsoft.SecurityInsights/dataConnectors@2023-02-01-preview' = {
  scope: law
  name: guid(law.id, 'AzureActiveDirectory')
  kind: 'AzureActiveDirectory'
  properties: {
    tenantId: tenantId
    dataTypes: {
      alerts: {
        state: 'Disabled'
      }
    }
  }
}

// Azure Activity is routed by a subscription-level diagnostic setting (see docs);
// the connector resource below makes Sentinel display connection health.
resource activityConnector 'Microsoft.SecurityInsights/dataConnectors@2023-02-01-preview' = {
  scope: law
  name: guid(law.id, 'AzureActivity')
  kind: 'GenericUI'
  properties: {
    connectorUiConfig: {
      id: 'AzureActivity'
      title: 'Azure Activity'
      publisher: 'Microsoft'
      descriptionMarkdown: 'Subscription activity log routed through a diagnostic setting.'
      graphQueries: [
        {
          metricName: 'Total data received'
          legend: 'AzureActivity'
          baseQuery: 'AzureActivity'
        }
      ]
      dataTypes: [
        {
          name: 'AzureActivity'
          lastDataReceivedQuery: 'AzureActivity | summarize Time = max(TimeGenerated) | where isnotempty(Time)'
        }
      ]
      connectivityCriterias: [
        {
          type: 'IsConnectedQuery'
          value: ['AzureActivity | summarize LastLogReceived = max(TimeGenerated) | project IsConnected = LastLogReceived > ago(1d)']
        }
      ]
      availability: {
        status: 1
        isPreview: false
      }
      permissions: {
        resourceProvider: [
          {
            provider: 'Microsoft.OperationalInsights/workspaces'
            permissionsDisplayText: 'read and write permissions are required.'
            providerDisplayName: 'Workspace'
            scope: 'Workspace'
            requiredPermissions: {
              write: true
              read: true
              delete: true
            }
          }
        ]
      }
      instructionSteps: [
        {
          title: 'Route the subscription activity log'
          description: 'az monitor diagnostic-settings create --name sentinel --resource /subscriptions/<sub> --workspace <workspaceId> --logs \'[{"category":"Administrative","enabled":true},{"category":"Security","enabled":true},{"category":"Policy","enabled":true}]\''
        }
      ]
    }
  }
}

output entraConnectorId string = entraConnector.id
