# Data connector setup

Which table each rule family needs, and how the data gets there. This repo
deploys the workspace-side pieces (`deploy/`); the source-side steps below are
documented because they are where onboarding usually breaks.

| Table | Rules that need it | Transport | Deployed by |
|---|---|---|---|
| `SecurityEvent` | all `sec-*` | Azure Monitor Agent + DCR (`Microsoft-SecurityEvent` stream) | `deploy/modules/dcr.bicep` + DCR association per VM |
| `Event` (System 7045) | `sec-7045-new-service-installed` | same DCR, `Microsoft-Event` stream with xPath on Service Control Manager | `deploy/modules/dcr.bicep` |
| `SigninLogs`, `AuditLogs` | all `signin-*`, `audit-*` | tenant diagnostic setting `Microsoft.AADIAM/diagnosticSettings` | `deploy/entra-diagnostics.bicep` (tenant scope) + connector resource in `connectors.bicep` |
| `OfficeActivity` | `office-*` | Office 365 connector (Sentinel Content Hub) | portal / `az sentinel data-connector create --kind Office365` |
| `AzureActivity` | `azure-nsg-*`, `azure-diagnostic-*` | subscription diagnostic setting to the workspace | `az monitor diagnostic-settings create` (see below) |
| `AzureDiagnostics` (Key Vault) | `azure-keyvault-access-anomaly` | per-vault diagnostic setting, category `AuditEvent` | `az monitor diagnostic-settings create` on each vault |
| `DeviceProcessEvents`, `DeviceEvents` | `mde-*`, `hunt-mde-*` | Microsoft Defender XDR connector (requires Defender for Endpoint licence) | portal (tenant consent) |
| `CommonSecurityLog` | `csl-*`, `hunt-csl-*` | CEF via AMA on a Linux forwarder | AMA + DCR `Microsoft-CommonSecurityLog` stream |
| `ThreatIntelligenceIndicator` | `signin-from-threat-intel-ip` | TAXII / Defender TI / upload API connector | portal |

## 1. Windows Security Events via AMA (Windows Server 2022)

The lab that this repo builds on already has one server streaming 4624/4625.
Steps to reproduce and to extend it to every event the rules need:

1. Install the Azure Monitor Agent extension (Azure VM) or onboard the host to
   Azure Arc and install `AzureMonitorWindowsAgent`.
   ```bash
   az vm extension set --publisher Microsoft.Azure.Monitor --name AzureMonitorWindowsAgent \
     --resource-group rg-lab --vm-name srv-file01 --enable-auto-upgrade true
   ```
2. Deploy the DCR (`deploy/main.bicep` with `securityEventsTier=Common`). The
   `Common` tier includes every event ID used by the rules here. `Minimal` drops
   4648, 4697, 4698, 4769, 4776 and the AppLocker channel, which disables five
   rules - the validator does not know which tier is deployed, so check the
   table above before choosing `Minimal`.
3. Associate the DCR with each VM:
   ```bash
   az monitor data-collection rule association create --name sentinel-security-events \
     --rule-id "$DCR_ID" --resource "$VM_ID"
   ```
4. Turn on the audit subcategories the rules depend on (GPO or `auditpol`):
   | Subcategory | Events | Rules |
   |---|---|---|
   | Logon / Logoff: Logon | 4624, 4625, 4648 | brute force, success-after-failures, explicit creds |
   | Account Management: User Account Management | 4720 | account created |
   | Account Management: Security Group Management | 4728, 4732, 4756 | privileged group add |
   | Detailed Tracking: Process Creation **+ "Include command line"** | 4688 | encoded PowerShell |
   | Object Access: Other Object Access Events | 4698 | scheduled task |
   | System: Security System Extension | 4697 | new service |
   | Policy Change: Audit Policy Change | 4719 | audit policy change |
   | Account Logon: Credential Validation | 4776 | NTLM spray |
   | Account Logon: Kerberos Service Ticket Operations | 4769 | Kerberoasting hunt |
   ```powershell
   auditpol /set /subcategory:"Process Creation" /success:enable
   reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
   ```
5. Verify:
   ```kql
   SecurityEvent
   | where TimeGenerated > ago(1h)
   | summarize count() by Computer, EventID
   | sort by Computer asc, EventID asc
   ```
   and check the 4688 rows have a non-empty `CommandLine`.

## 2. Entra ID sign-in and audit logs

Entra ID logs are routed by a **tenant-level** diagnostic setting, which is
why it is a separate Bicep file with `targetScope = 'tenant'`.

```bash
az deployment tenant create --location eastus -f deploy/entra-diagnostics.bicep \
  -p workspaceResourceId=$WORKSPACE_ID
```

Requirements:
* Entra ID P1 or P2 licence (P2 for `RiskLevelDuringSignIn` and the risky-user
  categories that `signin-high-risk-successful` relies on).
* The deploying account needs Security Administrator or Global Administrator
  plus Contributor on the workspace.
* Categories enabled: `AuditLogs`, `SignInLogs`, `NonInteractiveUserSignInLogs`,
  `ServicePrincipalSignInLogs`, `RiskyUsers`, `UserRiskEvents`.
  Non-interactive sign-ins are large; see `cost-note.md` before enabling them in production.

Verify:
```kql
union SigninLogs, AuditLogs
| where TimeGenerated > ago(1h)
| summarize count() by Type
```

## 3. Azure Activity and Key Vault

```bash
# subscription activity log
az monitor diagnostic-settings create --name sentinel-activity \
  --resource /subscriptions/$SUB --workspace $WORKSPACE_ID \
  --logs '[{"category":"Administrative","enabled":true},{"category":"Security","enabled":true},
           {"category":"Policy","enabled":true},{"category":"Alert","enabled":true}]'

# each Key Vault
az monitor diagnostic-settings create --name sentinel-kv \
  --resource $KEYVAULT_ID --workspace $WORKSPACE_ID \
  --logs '[{"category":"AuditEvent","enabled":true}]'
```

Key Vault rows land in `AzureDiagnostics` with `ResourceProvider == "MICROSOFT.KEYVAULT"`.
The caller identity columns used by the anomaly rule are
`identity_claim_http_schemas_xmlsoap_org_ws_2005_05_identity_claims_upn_s` (users) and
`identity_claim_appid_g` (service principals / managed identities).

## 4. Office 365, Defender XDR, Threat Intelligence

These connectors require tenant consent and are enabled from **Content Hub**
in the portal; they have no stable ARM representation this repo could deploy
unattended. Once enabled:

* Office 365: tick Exchange, SharePoint and Teams. `OfficeActivity` arrives
  with a 15-30 minute delay, so the `office-*` rules use `PT1H` windows.
* Defender XDR: enable the `DeviceProcessEvents` and `DeviceEvents` tables
  (under *Advanced hunting events*). Only `mde-*` rules need them.
* Threat Intelligence: the TAXII connector with a free feed (for example a
  community abuse list) is enough to exercise `signin-from-threat-intel-ip`.

## 5. CEF firewall logs

A Linux forwarder running AMA with the CEF DCR receives syslog from the
firewall on 514/udp and writes `CommonSecurityLog`. The beaconing rule needs
`DeviceAction`, `SourceIP`, `DestinationIP`, `DestinationPort` and
`SentBytes`; most vendors populate these in their CEF mapping. Validate with:

```kql
CommonSecurityLog
| where TimeGenerated > ago(1h)
| summarize count() by DeviceVendor, DeviceProduct, DeviceAction
```
