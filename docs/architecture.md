# Architecture

This repository treats Microsoft Sentinel content the way application code is
treated: rules are YAML in git, every change is validated and linted in CI, the
validated content is converted to ARM and deployed by Bicep, and the
deployed workspace feeds the SOC workbook and playbooks.

## Data flow

```mermaid
flowchart LR
    subgraph Sources
        WS[Windows Server 2022<br/>Security + System log]
        ENTRA[Entra ID<br/>SignInLogs / AuditLogs]
        O365[Microsoft 365<br/>OfficeActivity]
        AZ[Azure subscription<br/>AzureActivity / Key Vault diag]
        MDE[Defender for Endpoint<br/>DeviceProcessEvents / DeviceEvents]
        FW[Firewall CEF<br/>CommonSecurityLog]
    end

    WS -->|Azure Monitor Agent| DCR[Data Collection Rule<br/>xPath Security filter]
    DCR --> LAW[(Log Analytics<br/>workspace)]
    ENTRA -->|tenant diagnostic setting| LAW
    O365 -->|Office 365 connector| LAW
    AZ -->|diagnostic settings| LAW
    MDE -->|Defender XDR connector| LAW
    FW -->|AMA CEF forwarder| LAW

    LAW --> SENTINEL[Microsoft Sentinel]
    SENTINEL --> RULES[Scheduled analytics rules]
    RULES --> INC[Incidents]
    INC --> AUTO[Automation rules]
    AUTO --> PB1[Enrich-IP-Reputation]
    AUTO --> PB2[Block-IP-NSG-Teams]
    AUTO --> PB3[Disable-User-Revoke-Sessions]
    SENTINEL --> WB[SOC overview workbook]
    SENTINEL --> HUNT[Hunting queries]
```

## Delivery pipeline

```mermaid
flowchart LR
    DEV[Analyst edits<br/>analytics-rules/*.yaml] --> PR[Pull request]
    PR --> V[validate_rules.py<br/>schema, UUID, tactics, entities]
    PR --> L[kql_lint.py<br/>brackets, pipes, has vs contains, windows]
    PR --> S[simulate.py<br/>KQL subset vs samples/]
    PR --> T[pytest]
    V & L & S & T --> C[yaml_to_arm.py<br/>rules-array.json]
    C --> COV[attack_coverage.py<br/>ATTACK-COVERAGE.md + Navigator layer]
    C --> MERGE{merge to main}
    MERGE -->|environment: sentinel-prod| LOGIN[azure/login OIDC]
    LOGIN --> WHATIF[az deployment group what-if]
    WHATIF --> DEPLOY[az deployment group create<br/>deploy/main.bicep]
    DEPLOY --> LAW[(Sentinel workspace)]
```

## Component responsibilities

| Component | Owns | Does not own |
|---|---|---|
| `analytics-rules/` | detection logic, thresholds, entity mappings, incident grouping | infrastructure, who gets paged |
| `hunting-queries/` | exploratory queries with tactics/techniques tags | alerts (they never create incidents) |
| `tools/` | validation, linting, conversion, coverage, simulation | deployment credentials |
| `deploy/` | workspace, Sentinel onboarding, DCR, connectors, rule deployment | data-source side configuration (AMA install, diagnostic settings on sources) |
| `playbooks/` | response actions as Logic Apps | deciding *when* to run (automation rules are configured in the workspace) |
| `workbooks/` | SOC metrics | detection logic |
| `.github/workflows/` | gatekeeping and deployment | secrets (stored in the GitHub environment) |

## Rule file anatomy

Every rule follows the Azure-Sentinel repository schema so it can be pasted
into a Content Hub solution or submitted upstream:

```yaml
id: <uuid>                      # stable identity; becomes the alertRules resource name
name: <display name>
description: |                   # why it exists, what it catches, known FP sources
severity: High|Medium|Low|Informational
requiredDataConnectors: [...]   # connectorId + dataTypes
queryFrequency: PT1H             # how often it runs (>= PT5M)
queryPeriod: PT1H                # lookback (>= queryFrequency, <= P14D)
triggerOperator: gt              # gt|lt|eq|ne
triggerThreshold: 0              # result-count threshold
tactics: [CredentialAccess]      # Sentinel enum spelling (no spaces)
relevantTechniques: [T1110.001]
query: |                         # KQL
entityMappings: [...]            # <= 10 entities, <= 3 identifiers each, columns must exist in the query
customDetails: {...}             # columns surfaced on the alert
alertDetailsOverride: {...}      # dynamic title/description
incidentConfiguration: {...}     # grouping
eventGroupingSettings: {aggregationKind: AlertPerResult}
version: 1.0.0
kind: Scheduled
```
