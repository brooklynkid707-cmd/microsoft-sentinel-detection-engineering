// Deploys hunting queries as workspace saved searches in the "Hunting Queries" category.
// Sentinel reads the tactics/techniques tags to show them on the Hunting blade.
param workspaceName string

var queries = loadJsonContent('../generated/hunting-array.json')

resource law 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}

resource huntingQueries 'Microsoft.OperationalInsights/workspaces/savedSearches@2020-08-01' = [for q in queries: {
  parent: law
  name: q.id
  properties: {
    category: 'Hunting Queries'
    displayName: q.displayName
    query: q.query
    version: 2
    tags: [
      {
        name: 'description'
        value: q.description
      }
      {
        name: 'tactics'
        value: q.tactics
      }
      {
        name: 'techniques'
        value: q.techniques
      }
      {
        name: 'createdBy'
        value: 'detection-engineering-repo'
      }
    ]
  }
}]

output queryCount int = length(queries)
