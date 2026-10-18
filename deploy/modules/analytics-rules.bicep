// Deploys every scheduled analytics rule from generated/rules-array.json.
//
// The JSON is produced by `python tools/yaml_to_arm.py` from analytics-rules/*.yaml;
// CI regenerates it on every run so the file in git is never stale. Each entry is
// { ruleId, kind, properties } where properties already has the ARM shape.
param workspaceName string

var rules = loadJsonContent('../generated/rules-array.json')

resource law 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}

resource alertRules 'Microsoft.SecurityInsights/alertRules@2023-02-01-preview' = [for rule in rules: {
  scope: law
  name: rule.ruleId
  kind: 'Scheduled'
  properties: rule.properties
}]

output ruleCount int = length(rules)
output ruleIds array = [for (rule, i) in rules: rule.ruleId]
