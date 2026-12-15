![Microsoft Sentinel Detection Engineering](docs/images/cover.png)

# Microsoft Sentinel Detection Engineering

Detection-engineering-as-code for Microsoft Sentinel: 28 scheduled analytics rules and 12 hunting queries in the Azure-Sentinel YAML schema, validated, linted, simulated and converted to ARM by Python tooling, deployed with Bicep from GitHub Actions, backed by a SOC workbook, three SOAR playbooks and an ATT&CK coverage map.

![Python](https://img.shields.io/badge/python-3.11%2B-blue) ![License: MIT](https://img.shields.io/badge/license-MIT-green) ![Tests](https://img.shields.io/badge/tests-43%20passing-brightgreen) ![Rules](https://img.shields.io/badge/analytics%20rules-28-0078d4) ![Hunts](https://img.shields.io/badge/hunting%20queries-12-0078d4)

## Why this project exists

My previous Sentinel lab (Windows Server 2022 -> Azure Monitor Agent -> Data Collection Rule -> Log Analytics, with hand-written KQL for 4624/4625) proved the pipeline works. What a SOC actually needs on top of that is a **repeatable way to ship detections**: rules that live in git, are checked before they can break a workspace, map to ATT&CK, and arrive with a response procedure and a playbook. This repository is that layer - the same workflow a detection engineer runs day to day, with every tool runnable locally and in CI without an Azure subscription.

## What it demonstrates

- Writing **production-shaped KQL** across SecurityEvent, SigninLogs, AuditLogs, OfficeActivity, AzureActivity, AzureDiagnostics, DeviceProcessEvents and CommonSecurityLog, with entity mappings, custom details, dynamic alert titles and incident grouping on every rule
- **Schema validation and linting** of Sentinel YAML (UUIDs, tactic enum, technique IDs, entity identifiers, scheduling limits, bracket balance, `has` vs `contains`, lookback sanity) so a bad rule fails a PR instead of a deployment
- A **KQL-subset simulator** that executes 13 of the 28 rules against synthetic SecurityEvent/SigninLogs data and shows the planted attacks firing (and is honest about the 15 it cannot run)
- **Infrastructure as code**: Bicep for the workspace, Sentinel onboarding, AMA DCR with xPath tiers, Entra diagnostic routing, and a loop that deploys every rule from generated JSON
- **CI/CD**: GitHub Actions validates on PR, fails on stale generated files, and deploys to `main` via OIDC `azure/login` into a protected environment
- **SOAR**: three Logic App playbooks (NSG block + Teams, Entra user disable + session revoke, AbuseIPDB enrichment) with trigger, connection and least-privilege permission documentation
- **ATT&CK coverage engineering**: a generated tactic x technique matrix and a Navigator layer, used to find gaps
- **Operational documentation**: data-connector setup, detection lifecycle, per-rule tuning guide, incident-response SOPs that link rules to playbooks, and an ingestion cost note

| Feature | CompTIA Security+ (SY0-701) | MITRE ATT&CK | NIST CSF 2.0 |
|---|---|---|---|
| Analytics rules on Windows auth, Entra sign-ins, Office, Azure control plane | 4.4 Security alerting and monitoring (SIEM, log aggregation, alert tuning) | T1110 Brute Force, T1110.003 Password Spraying, T1078.004 Cloud Accounts, T1621 MFA Request Generation | DETECT (DE.CM, DE.AE) |
| Persistence / defense-evasion rules (4720, 4732, 4698, 7045, 1102, 4719) | 2.4 Indicators of malicious activity; 4.4 | T1136 Create Account, T1098 Account Manipulation, T1053.005 Scheduled Task, T1543.003 Windows Service, T1070.001 Clear Event Logs, T1562.002 Disable Logging | DETECT, RESPOND (RS.AN) |
| Encoded PowerShell, LOLBins, LSASS dump | 2.4; 4.5 Modifying enterprise capabilities | T1059.001 PowerShell, T1218 System Binary Proxy Execution, T1003.001 LSASS Memory | DETECT |
| Mailbox forwarding, mass download, app consent, beaconing | 2.2 Threat vectors; 4.4 | T1114.003 Email Forwarding Rule, T1530 Data from Cloud Storage, T1528 Steal Application Access Token, T1071.001 Web Protocols | DETECT, PROTECT |
| Bicep workspace, DCR, connectors, Entra diagnostics | 3.1 Cloud security architecture; 3.3 Secure infrastructure (logging) | - | PROTECT (PR.PS), GOVERN |
| NSG rule exposure / diagnostics deletion rules | 3.1 Network security in the cloud; 2.4 | T1562.007 Disable Cloud Firewall, T1562.008 Disable Cloud Logs, T1190 Exploit Public-Facing Application | DETECT, PROTECT |
| Playbooks (block IP, disable user, enrich) + automation rules | 4.7 Automation and orchestration (SOAR, playbooks, scripting); 4.8 Incident response | - | RESPOND (RS.MI, RS.CO) |
| Validator / linter / converter / CI gate | 4.7 Automation (guard rails, CI/CD); 5.1 Security governance (change management) | - | GOVERN (GV.PO), PROTECT |
| ATT&CK coverage matrix + Navigator layer | 4.4 Monitoring coverage; 5.2 Risk management | whole matrix | IDENTIFY (ID.RA) |
| Tuning guide, SOPs, cost note | 4.8 Incident response process; 5.4 Security compliance (metrics) | - | RESPOND, RECOVER |

## Architecture

```mermaid
flowchart LR
    subgraph Sources
        WS[Windows Server 2022<br/>Security + System]
        ENTRA[Entra ID]
        O365[Microsoft 365]
        AZ[Azure Activity / Key Vault]
        MDE[Defender for Endpoint]
        FW[Firewall CEF]
    end
    WS -->|AMA| DCR[DCR xPath filter] --> LAW[(Log Analytics)]
    ENTRA -->|tenant diag setting| LAW
    O365 & AZ & MDE & FW --> LAW
    LAW --> SEN[Microsoft Sentinel]

    subgraph Repo["this repository"]
        YAML[analytics-rules/*.yaml<br/>hunting-queries/*.yaml] --> VAL[validate_rules.py<br/>kql_lint.py]
        VAL --> SIM[simulate.py vs samples/]
        VAL --> CONV[yaml_to_arm.py] --> GEN[deploy/generated/*.json]
        VAL --> COV[attack_coverage.py] --> MD[docs/ATTACK-COVERAGE.md<br/>navigator-layer.json]
        GEN --> BICEP[deploy/main.bicep] -->|GitHub Actions + OIDC| SEN
    end

    SEN --> INC[Incidents] --> AUTO[Automation rules]
    AUTO --> PB1[Enrich-IP-Reputation]
    AUTO --> PB2[Block-IP-NSG-Teams]
    AUTO --> PB3[Disable-User-Revoke-Sessions]
    SEN --> WB[SOC overview workbook]
```

More detail in [`docs/architecture.md`](docs/architecture.md).

## Quickstart

```bash
git clone https://github.com/brooklynkid707-cmd/microsoft-sentinel-detection-engineering.git
cd microsoft-sentinel-detection-engineering
pip install --break-system-packages -r requirements.txt   # pyyaml + pytest only

make all        # validate -> lint -> coverage -> convert -> simulate -> test
```

Individual steps:

```bash
python tools/validate_rules.py analytics-rules hunting-queries        # schema validation
python tools/kql_lint.py analytics-rules hunting-queries --strict      # KQL lint
python scripts/generate_sample_data.py --out samples                   # regenerate synthetic data
python tools/simulate.py --samples samples --rules analytics-rules     # run the KQL subset
python tools/attack_coverage.py                                        # docs/ATTACK-COVERAGE.md + navigator layer
python tools/yaml_to_arm.py                                            # deploy/generated/*.json
python -m pytest -q
```

Deploy to Azure (needs a subscription; see [`deploy/README.md`](deploy/README.md)):

```bash
az group create -n rg-sentinel -l eastus
az deployment group create -g rg-sentinel -f deploy/main.bicep -p workspaceName=law-sentinel-lab
az deployment tenant create -l eastus -f deploy/entra-diagnostics.bicep -p workspaceResourceId=<workspace id>
```

### CI/CD secrets

The `deploy` job in `.github/workflows/validate-and-deploy.yml` runs only on `main`, after `validate` passes, inside the GitHub environment `sentinel-prod` (add a required reviewer there). It needs these environment secrets:

| Secret | Value |
|---|---|
| `AZURE_CLIENT_ID` | app registration / managed identity with a federated credential for `repo:<owner>/<repo>:environment:sentinel-prod` |
| `AZURE_TENANT_ID` | tenant id |
| `AZURE_SUBSCRIPTION_ID` | subscription that holds the workspace |
| `AZURE_RESOURCE_GROUP` | resource group of the workspace |
| `SENTINEL_WORKSPACE_NAME` | Log Analytics workspace name |

The identity needs **Microsoft Sentinel Contributor** and **Log Analytics Contributor** on the resource group, plus **Monitoring Contributor** for the DCR. No client secret is stored: `azure/login@v2` uses OIDC.

## Sample output

Captured from `make all` on the committed samples (Python 3.13, Linux):

```text
$ make validate
PASS: 40 files checked, 0 errors, 0 warnings

$ make lint
PASS: 40 files linted, 0 errors, 0 warnings

$ make coverage
rules loaded: 40
tactics covered: 11/14 -> InitialAccess, Execution, Persistence, PrivilegeEscalation, DefenseEvasion, CredentialAccess, LateralMovement, Collection, CommandAndControl, Exfiltration, Impact
techniques covered: 60
wrote docs/ATTACK-COVERAGE.md and docs/navigator-layer.json

$ make convert
converted 28 rules -> deploy/generated/analytics-rules.json (131,263 bytes)
bicep array -> deploy/generated/rules-array.json
converted 12 hunting queries -> deploy/generated/hunting-array.json

$ make simulate
clock: now() = 2026-03-14T15:58:00Z (newest sample + 1m)
rules evaluated: 28  supported by subset: 13  would fire: 13

  SKIP   audit-app-consent-grant.yaml                  unsupported: operator 'mv-expand' is not supported
  SKIP   audit-conditional-access-policy-change.yaml   unsupported: operator 'mv-expand' is not supported
  SKIP   audit-global-admin-added.yaml                 unsupported: operator 'mv-apply' is not supported
  SKIP   azure-diagnostic-settings-deleted.yaml        unsupported: no sample data for table AzureActivity
  SKIP   azure-keyvault-access-anomaly.yaml            unsupported: operator 'join' is not supported
  SKIP   azure-nsg-rule-opens-rdp-ssh.yaml             unsupported: no sample data for table AzureActivity
  SKIP   csl-firewall-beaconing.yaml                   unsupported: operator 'serialize' is not supported
  SKIP   mde-lolbin-proxy-execution.yaml               unsupported: no sample data for table DeviceProcessEvents
  SKIP   mde-lsass-memory-dump.yaml                    unsupported: no sample data for table DeviceProcessEvents
  SKIP   office-mailbox-forwarding-rule.yaml           unsupported: operator 'mv-apply' is not supported
  SKIP   office-mass-download.yaml                     unsupported: no sample data for table OfficeActivity
  FIRE   sec-1102-security-log-cleared.yaml            1 result row(s)
         TimeGenerated=2026-03-14T12:03:00.000Z, Computer=SRV-WEB01.corp.example.com, EventID=1102, Activity=1102 - The audit log was cleared., SubjectUserName=adm-mallory, SubjectDomainName=CORP, SubjectLogonId=0x3e7a1, SubjectUserSid=S-1-5-21-1004336348-1177238915-682003330-1105
  SKIP   sec-4624-success-after-failures.yaml          unsupported: operator 'join' is not supported
  FIRE   sec-4625-brute-force.yaml                     1 result row(s)
         TimeGenerated=2026-03-14T11:00:00Z, IpAddress=203.0.113.45, Computer=SRV-FILE01.corp.example.com, FailedAttempts=30, DistinctAccounts=5, TargetAccounts=[administrator, jdoe, bsmith, backup...], FirstFailure=2026-03-14T11:10:00Z, LastFailure=2026-03-14T11:19:40Z
  FIRE   sec-4648-explicit-credentials-lateral.yaml    1 result row(s)
         Computer=WS-ACCT07.corp.example.com, SubjectUserName=bsmith, SubjectDomainName=CORP, IpAddress=10.10.3.7, Attempts=6, DistinctTargets=6, Targets=[SRV-FILE01.corp.example.com, SRV-SQL02.corp.example.com, DC01.corp.example.com, SRV-WEB01.corp.example.com...], TargetAccounts=[adm-mallory], Processes=[C:\Windows\System32\wsmprovhost.exe], FirstSeen=2026-03-14T12:30:00Z, LastSeen=2026-03-14T12:33:20Z
  FIRE   sec-4688-encoded-powershell.yaml              1 result row(s)
         TimeGenerated=2026-03-14T12:20:00.000Z, Computer=WS-ACCT07.corp.example.com, SubjectUserName=bsmith, SubjectDomainName=CORP, Process=powershell.exe, NewProcessName=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe, NewProcessId=0x1f44, CommandLine=powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AMgAwADMALgAwAC4AMQAxADMALgA0ADUALwBzAHQAYQBnAGUALgBwAHMAMQAnACkA, ParentProcessName=C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE, TokenElevationType=%%1938
  FIRE   sec-4698-scheduled-task-created.yaml          1 result row(s)
         TimeGenerated=2026-03-14T12:04:00.000Z, Computer=SRV-WEB01.corp.example.com, SubjectUserName=adm-mallory, SubjectDomainName=CORP, TaskName=\WindowsUpdateCheck, TaskCommand=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe, TaskArguments=-nop -w hidden -File C:\Users\Public\update.ps1, RunAsUser=S-1-5-18, TaskContent=<?xml version="1.0" encoding="UTF-16"?>... (truncated here only)
  FIRE   sec-4719-audit-policy-changed.yaml            1 result row(s)
         TimeGenerated=2026-03-14T12:02:00.000Z, Computer=SRV-WEB01.corp.example.com, SubjectUserName=adm-mallory, SubjectDomainName=CORP, SubjectLogonId=0x3e7a1, CategoryId=%%8274, SubcategoryGuid={0CCE922B-69AE-11D9-BED3-505054503030}, AuditPolicyChanges=%%8448, %%8450, Activity=4719 - System audit policy was changed.
  FIRE   sec-4720-local-account-created.yaml           1 result row(s)
         TimeGenerated=2026-03-14T12:00:00.000Z, Computer=SRV-WEB01.corp.example.com, SubjectUserName=adm-mallory, SubjectDomainName=CORP, SubjectLogonId=0x3e7a1, TargetUserName=svc_backup2, TargetDomainName=SRV-WEB01, TargetSid=S-1-5-21-1004336348-1177238915-682003330-1104, Activity=4720 - A user account was created.
  FIRE   sec-4728-4732-privileged-group-add.yaml       1 result row(s)
         TimeGenerated=2026-03-14T12:01:00.000Z, Computer=SRV-WEB01.corp.example.com, EventID=4732, Activity=4732 - A member was added to a security-enabled local group., GroupName=Administrators, GroupDomain=Builtin, MemberAccount=svc_backup2, MemberSidValue=S-1-5-21-1004336348-1177238915-682003330-1104, SubjectUserName=adm-mallory, SubjectDomainName=CORP, SubjectLogonId=0x3e7a1
  FIRE   sec-4776-ntlm-password-spray.yaml             1 result row(s)
         Workstation=KALI-BOX, Computer=DC01.corp.example.com, TimeGenerated=2026-03-14T11:30:00Z, FailedAuths=15, DistinctAccounts=15, Accounts=[jdoe, bsmith, ljones, pwilson...], Reasons=[Wrong password], FirstSeen=2026-03-14T11:30:00Z, LastSeen=2026-03-14T11:31:10Z, AttemptsPerAccount=1.0
  SKIP   sec-7045-new-service-installed.yaml           unsupported: operator 'union' is not supported
  SKIP   signin-from-threat-intel-ip.yaml              unsupported: operator 'join' is not supported
  FIRE   signin-high-risk-successful.yaml              1 result row(s)
         TimeGenerated=2026-03-14T13:21:00.000Z, UserPrincipalName=ljones@example.com, AccountName=ljones, UPNSuffix=example.com, UserId=00000000-0000-4000-8000-874832525092, IPAddress=203.0.113.99, AppDisplayName=Office 365 Exchange Online, ClientAppUsed=Browser, UserAgent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edge/124.0, Location=GB, RiskLevelDuringSignIn=high, RiskLevelAggregated=high, RiskState=atRisk, RiskDetailText=none, RiskEvents=['unfamiliarFeatures', 'anonymizedIPAddress'], ConditionalAccessStatus=notApplied
  SKIP   signin-impossible-travel.yaml                 unsupported: operator 'serialize' is not supported
  FIRE   signin-legacy-authentication.yaml             1 result row(s)
         TimeGenerated=2026-03-14T10:40:00.000Z, UserPrincipalName=pwilson@example.com, AccountName=pwilson, UPNSuffix=example.com, UserId=00000000-0000-4000-8000-619838266629, IPAddress=198.51.100.23, ClientAppUsed=IMAP4, AppDisplayName=Office 365 Exchange Online, UserAgent=BAV2ROPC, Location=NG
  FIRE   signin-mfa-fatigue.yaml                       1 result row(s)
         TimeGenerated=2026-03-14T13:00:00Z, UserPrincipalName=ljones@example.com, AccountName=ljones, UPNSuffix=example.com, UserId=00000000-0000-4000-8000-874832525092, MfaPrompts=12, Denied=8, Timeouts=4, SourceIP=203.0.113.99, SourceIPs=[203.0.113.99], Apps=[Office 365 Exchange Online], FirstPrompt=2026-03-14T13:00:00Z, LastPrompt=2026-03-14T13:17:25Z
  FIRE   signin-password-spray-by-ip.yaml              1 result row(s)
         TimeGenerated=2026-03-14T10:00:00Z, IPAddress=198.51.100.77, FailedSignins=15, DistinctUsers=15, Users=[jdoe@example.com, bsmith@example.com, ljones@example.com, pwilson@example.com...], Apps=[Office 365 Exchange Online], Protocols=[Other clients], FirstAttempt=2026-03-14T10:15:00Z, LastAttempt=2026-03-14T10:17:48Z

$ make test
...........................................                              [100%]
43 passed in 1.99s
```

The synthetic data (`scripts/generate_sample_data.py`, RFC 5737 addresses, `example.com` users) plants one attack chain: `203.0.113.45` brute-forces `SRV-FILE01` and logs on as `jdoe`, `KALI-BOX` sprays 15 accounts over NTLM, the stolen `adm-mallory` account creates `svc_backup2` on `SRV-WEB01`, drops it into Administrators, weakens audit policy, clears the Security log and plants a scheduled task, and `bsmith`'s workstation runs an encoded download cradle and fans out with explicit credentials. On the identity side `198.51.100.77` sprays 15 users, the credential it finds is used over IMAP4, and `ljones` is push-bombed 12 times before a high-risk sign-in succeeds. Benign look-alikes (SCCM-launched encoded PowerShell, a non-privileged group add, scattered typo'd passwords) are planted too and correctly do not fire.

## Project layout

```text
microsoft-sentinel-detection-engineering/
├── analytics-rules/              28 scheduled rules (Sentinel YAML schema)
│   ├── sec-*.yaml                  SecurityEvent: 4625, 4624-after-4625, 4720, 4728/4732, 1102, 4688, 4698, 7045/4697, 4648, 4776, 4719
│   ├── signin-*.yaml               SigninLogs: impossible travel, MFA fatigue, legacy auth, TI IP, password spray, high-risk
│   ├── audit-*.yaml                AuditLogs: global admin, Conditional Access change, app consent
│   ├── office-*.yaml               OfficeActivity: forwarding rule, mass download
│   ├── azure-*.yaml                AzureActivity / AzureDiagnostics: NSG RDP/SSH, Key Vault anomaly, diagnostics deleted
│   ├── mde-*.yaml                  DeviceProcessEvents: LSASS dump, LOLBin proxy execution
│   └── csl-*.yaml                  CommonSecurityLog: beaconing
├── hunting-queries/              12 hunts (kind: hunting) with tactics / techniques
├── workbooks/soc-overview.workbook.json   incidents by severity, MTTA/MTTR, top entities, auth-failure trend, tactic coverage
├── playbooks/
│   ├── block-ip-nsg-teams/         Logic App ARM + README (trigger, connections, permissions)
│   ├── disable-user-revoke-sessions/
│   └── enrich-ip-reputation/
├── deploy/
│   ├── main.bicep                  workspace + Sentinel + DCR + connectors + rules + hunts
│   ├── modules/                    workspace, dcr, connectors, analytics-rules, hunting-queries
│   ├── entra-diagnostics.bicep     tenant-scoped Entra ID log routing
│   └── generated/                  output of yaml_to_arm.py (ARM template + Bicep arrays)
├── .github/workflows/validate-and-deploy.yml
├── tools/
│   ├── sentinel_schema.py          enums, limits, entity identifiers shared by all tools
│   ├── validate_rules.py           schema validation
│   ├── kql_lint.py                 KQL static checks
│   ├── attack_coverage.py          matrix + Navigator layer
│   ├── yaml_to_arm.py              YAML -> ARM / Bicep arrays / saved searches
│   └── simulate.py                 KQL-subset evaluator
├── scripts/generate_sample_data.py
├── samples/                      SecurityEvent.json, SigninLogs.json (synthetic)
├── docs/                         architecture, data-connectors, detection-lifecycle, tuning-guide,
│                                 incident-response-sops, cost-note, ATTACK-COVERAGE.md, navigator-layer.json
├── tests/                        43 pytest tests + bad-rule fixtures
├── Makefile  requirements.txt  LICENSE  .gitignore
```

## Detection details

### Rule inventory

| Rule | Table | Logic | Threshold / window | Severity | ATT&CK |
|---|---|---|---|---|---|
| `sec-4625-brute-force` | SecurityEvent | failed logons per source IP + host per hour, logon types 2/3/10, loopback excluded | >= 20 / PT1H | Medium | T1110.001 |
| `sec-4624-success-after-failures` | SecurityEvent | `join` of >= 10 failures with a later 4624 (types 3/10) for the same IP+account+host | 10 failures / PT2H lookback, hourly | High | T1110, T1078 |
| `sec-4720-local-account-created` | SecurityEvent | every 4720 by a non-machine account | any / PT1H | Low | T1136.001 |
| `sec-4728-4732-privileged-group-add` | SecurityEvent | 4728/4732/4756 where the group is in a tier-0 list; member DN parsed to a name | any / PT30M | High | T1098, T1078.002 |
| `sec-1102-security-log-cleared` | SecurityEvent | every 1102 | any / PT15M | High | T1070.001 |
| `sec-4688-encoded-powershell` | SecurityEvent | PowerShell with `-e[nc]` Base64 regex, or download cradle + evasion switch; SCCM/Intune parents excluded | any / PT15M | High | T1059.001, T1027 |
| `sec-4698-scheduled-task-created` | SecurityEvent | Command/Arguments extracted from task XML; scripting hosts, user-writable paths, URLs; `\Microsoft\Windows\` excluded | any / PT1H | Medium | T1053.005 |
| `sec-7045-new-service-installed` | SecurityEvent + Event | fuzzy union of 4697 and System 7045; suspicious path or 8-16 char random name | any / PT30M | High | T1543.003 |
| `sec-4648-explicit-credentials-lateral` | SecurityEvent | one account on one host using explicit creds to >= 5 distinct servers | 5 targets / PT1H | Medium | T1021, T1078.002 |
| `sec-4776-ntlm-password-spray` | SecurityEvent | one workstation failing NTLM for >= 10 accounts with <= 3 attempts each | 10 / PT30M | Medium | T1110.003 |
| `sec-4719-audit-policy-changed` | SecurityEvent | 4719 removing success/failure auditing (`%%8448`/`%%8450`) by a human account | any / PT1H | Medium | T1562.002 |
| `signin-impossible-travel` | SigninLogs | consecutive successes per user, `geo_distance_2points` / elapsed time > 900 km/h and > 500 km | hourly over P1D | Medium | T1078.004 |
| `signin-mfa-fatigue` | SigninLogs | >= 10 MFA challenges (500121/50074/50076) in an hour, denials and timeouts counted | 10 / PT1H | High | T1621 |
| `signin-legacy-authentication` | SigninLogs | successful sign-in over IMAP/POP/SMTP/ActiveSync/"Other clients" | any / PT1H | Medium | T1078.004, T1556.006 |
| `signin-from-threat-intel-ip` | SigninLogs + TI | join on active, confidence >= 50 network indicators seen before the sign-in | any / PT1H sign-ins, P14D IOCs | High | T1078.004 |
| `signin-password-spray-by-ip` | SigninLogs | one IP with failures for >= 10 distinct users per hour, guests excluded | 10 / PT1H | Medium | T1110.003 |
| `signin-high-risk-successful` | SigninLogs | `RiskLevelDuringSignIn == high` and `ResultType == 0` | any / PT15M | High | T1078.004 |
| `audit-global-admin-added` | AuditLogs | role-membership ops, role name from `modifiedProperties` via `mv-apply`, tier-0 role list | any / PT30M | High | T1098.003 |
| `audit-conditional-access-policy-change` | AuditLogs | CA add/update/delete; severity column High when state becomes disabled or deleted | any / PT30M | High (dynamic) | T1556, T1562.001 |
| `audit-app-consent-grant` | AuditLogs | consent ops with mailbox/file/directory-write/offline_access scopes or admin consent | any / PT1H | High | T1098.003, T1528 |
| `office-mailbox-forwarding-rule` | OfficeActivity | forwarding parameters parsed from `Parameters` JSON; `ExternalTarget` flag vs accepted domains | any / PT1H | High | T1114.003 |
| `office-mass-download` | OfficeActivity | >= 100 distinct files per user + IP per hour | 100 / PT1H | Medium | T1530, T1567 |
| `azure-nsg-rule-opens-rdp-ssh` | AzureActivity | request body parsed; inbound Allow from Any/Internet to 22/3389 (single, list or range) | any / PT30M | High | T1562.007, T1190 |
| `azure-keyvault-access-anomaly` | AzureDiagnostics | per caller + vault hourly baseline over 14 d; > 5x baseline + 20, or new caller reading >= 5 secrets | hourly over P14D | Medium | T1555, T1552 |
| `azure-diagnostic-settings-deleted` | AzureActivity | diagnosticSettings / logProfiles / workspace dataSources delete | any / PT30M | High | T1562.008 |
| `mde-lsass-memory-dump` | DeviceProcessEvents | procdump, comsvcs MiniDump, taskmgr, Out-Minidump, mimikatz/nanodump/dumpert strings | any / PT15M | High | T1003.001 |
| `mde-lolbin-proxy-execution` | DeviceProcessEvents | 14 LOLBins with a URL / UNC / script-protocol / certutil payload indicator; installer parents excluded | any / PT30M | Medium | T1218.x |
| `csl-firewall-beaconing` | CommonSecurityLog | inter-arrival time per src/dst/port via `prev()`; >= 20 connections, jitter < 10 %, 30 s-1 h period | hourly over P1D | Medium | T1071.001, T1573 |

### Threshold rationale and false positives

- **Count thresholds** come from attack-tool defaults, not from guesswork: Hydra/Medusa/CrackMapExec make dozens of attempts per minute (20 in an hour is conservative); sprays by design touch many accounts once (hence `AttemptsPerAccount <= 3` and `DistinctUsers >= 10`); MFA bombing tools send a prompt every few seconds (10 in an hour is low enough to catch a slow one).
- **Windows** match the aggregation: `summarize ... bin(TimeGenerated, 1h)` rules run hourly over one hour so each run sees exactly one bucket; the `join` rule looks back two hours so a failure burst at 59 minutes past and a success at 1 minute past are still correlated; the impossible-travel and beaconing rules need a day of context and pay for it in query cost (see `docs/cost-note.md`).
- **Exclusions are specific** (parent process path, UPN, egress IP) rather than broad. Each rule's `description` names its known benign sources and `docs/tuning-guide.md` lists the knob to turn for every one of the 28 rules.
- **Severity** follows the SOP: anything that implies a credential is already in attacker hands (success after failures, MFA fatigue, high-risk success, TI IP, log clear, LSASS dump, Global Admin, CA change, consent grant, forwarding rule, NSG exposure, logging removed) is High; volume-based signals that need confirmation are Medium; inventory-style signals are Low.
- **Entity mappings** are present on every rule and are validated against the query columns, so incidents always have an Account, Host or IP to pivot on and to feed the playbooks. UPNs are split into `Name` + `UPNSuffix` the way Microsoft's own templates do.

### What the tooling checks

| Tool | Checks |
|---|---|
| `validate_rules.py` | required fields per kind; RFC 4122 UUID + duplicates across the set; severity / operator / kind enums; ISO 8601 durations within `PT5M`..`P14D` and period >= frequency; tactic enum spelling; `T1234[.001]` technique format; non-empty KQL; <= 10 entity mappings, <= 3 identifiers each, known entity types and identifiers, every `columnName` present in the query; semantic `version`; connector ids |
| `kql_lint.py` | balanced `()[]{}` ignoring strings (incl. `@"verbatim"`) and `//` comments; unterminated strings; `search` operator; more than one pipe per line; `contains` on tokenised columns (CommandLine, Process, UserAgent, ...); `ago()` beyond `queryPeriod`; hunting queries with no time scoping; `--strict` turns warnings into failures |
| `simulate.py` | runs rules whose KQL is inside the supported subset (`where`, `summarize`, `extend`, `project[-away\|-rename\|-reorder]`, `sort`, `take`, scalar `let`, `dynamic([])`, string/term operators, `case/iff/coalesce/extract/split/bin/round`, `count/dcount/countif/make_set/min/max/sum`) and reports `join`, `union`, `mv-expand`, `mv-apply`, `parse`, `serialize`/`prev` and tabular `let` as unsupported rather than approximating them |
| `attack_coverage.py` | tactic x technique matrix with rule counts, per-tactic summary, per-technique rule index, uncovered-tactic list, Navigator 4.5 layer scored by rule count |
| `yaml_to_arm.py` | `Microsoft.OperationalInsights/workspaces/providers/alertRules` resources with `GreaterThan`-style operators, grouping config, custom details, alert overrides; Bicep-loadable arrays for rules and hunting saved searches |

## What I learned / Next steps

**Learned**

- The Sentinel YAML schema is strict in ways the portal hides: tactics are spelled without spaces, entity identifiers are per-type, and the alert rule API rejects a `columnName` that the query does not project. Encoding those rules in a validator caught two malformed rule files of my own (unquoted colons in `name`) before anything was deployed.
- `has` is not `contains`: writing the linter forced me to understand term indexing in Log Analytics, which is both a cost and a correctness issue (`has "-enc"` matches the term `enc`).
- Writing a KQL subset evaluator was the fastest way to learn KQL semantics properly (`summarize` key handling, `make_set` ordering, `in` vs `in~`, how `prev()` needs `serialize`). It also made the limits obvious: anything with `join`, `mv-expand` or window functions needs a real workspace to test.
- Playbook permissions are the hard part of SOAR. The Graph application permissions for disabling a user (`User.EnableDisableAccount.All`, `User.RevokeSessions.All`) are narrower than `User.ReadWrite.All` and the fact that Graph refuses to disable privileged-role holders is a safety feature worth keeping.
- Cost is a detection-engineering input. The beaconing rule is correct and still may not be deployable on a large firewall feed without downgrading it to a daily hunt.

**Next steps**

- Replace the simulator's synthetic tables with a replay harness that posts the samples into a real workspace through the Logs Ingestion API and asserts on `SecurityAlert`, so the 15 unsupported rules get end-to-end tests too.
- Add NRT rules for the three events where minutes matter (1102, LSASS dump, Global Admin add) and a UEBA-based variant of the Key Vault anomaly.
- Generate the automation rules (`Microsoft.SecurityInsights/automationRules`) from a YAML map of rule -> playbook so the SOP table in `docs/incident-response-sops.md` is deployed, not just documented.
- Close the three uncovered tactics (Reconnaissance, Resource Development, Discovery) with Entra ID enumeration and Azure Resource Graph query detections.
- Wire the ATT&CK coverage output into the workbook so coverage and actual alert volume per tactic sit side by side.

---

JP Scirica — CompTIA Security+ | linkedin.com/in/jp-scirica
