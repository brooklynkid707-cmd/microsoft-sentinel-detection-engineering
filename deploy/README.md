# deploy/

Infrastructure-as-code for the Sentinel workspace and everything the rules need.

| File | Scope | What it deploys |
|---|---|---|
| `main.bicep` | resource group | workspace + Sentinel, DCR, connectors, analytics rules, hunting queries |
| `modules/workspace.bicep` | rg | Log Analytics workspace (PerGB2018, daily cap), `SecurityInsights` solution, onboarding state |
| `modules/dcr.bicep` | rg | AMA Data Collection Rule: Security log (Minimal / Common / All xPath tiers) -> `SecurityEvent`, System 7045 -> `Event` |
| `modules/connectors.bicep` | rg | Entra ID data connector resource, Azure Activity connector UI |
| `modules/analytics-rules.bicep` | rg | loops over `generated/rules-array.json` -> `Microsoft.SecurityInsights/alertRules` |
| `modules/hunting-queries.bicep` | rg | loops over `generated/hunting-array.json` -> `savedSearches` (category *Hunting Queries*) |
| `entra-diagnostics.bicep` | **tenant** | `Microsoft.AADIAM/diagnosticSettings` routing SignInLogs / AuditLogs / risk logs to the workspace |
| `generated/analytics-rules.json` | rg | stand-alone ARM template with the same rules (for `az deployment group create` without Bicep) |

`generated/*` is produced by `python tools/yaml_to_arm.py`; never edit it by hand.
CI regenerates it on every run and fails if the committed copy drifts.

## Deploy by hand

```bash
# 0. regenerate the rule JSON from YAML
python tools/yaml_to_arm.py --rules analytics-rules --out deploy/generated/analytics-rules.json \
  --bicep-array deploy/generated/rules-array.json --hunting hunting-queries \
  --hunting-array deploy/generated/hunting-array.json

# 1. workspace, Sentinel, DCR, connectors, rules
az group create -n rg-sentinel -l eastus
az deployment group create -g rg-sentinel -f deploy/main.bicep \
  -p workspaceName=law-sentinel-lab securityEventsTier=Common dailyQuotaGb=2

# 2. (tenant admin) route Entra ID logs
az deployment tenant create -l eastus -f deploy/entra-diagnostics.bicep \
  -p workspaceResourceId=$(az monitor log-analytics workspace show -g rg-sentinel -n law-sentinel-lab --query id -o tsv)

# 3. attach the DCR to each Windows server (AMA must be installed)
DCR=$(az deployment group show -g rg-sentinel -n main --query properties.outputs.dcrId.value -o tsv)
az monitor data-collection rule association create --name sentinel-security-events \
  --rule-id "$DCR" --resource /subscriptions/<sub>/resourceGroups/rg-lab/providers/Microsoft.Compute/virtualMachines/srv-file01
```

## What-if before apply

```bash
az deployment group what-if -g rg-sentinel -f deploy/main.bicep -p workspaceName=law-sentinel-lab
```

The GitHub Actions workflow runs exactly these commands; see
`.github/workflows/validate-and-deploy.yml` and the secrets table in the root README.
