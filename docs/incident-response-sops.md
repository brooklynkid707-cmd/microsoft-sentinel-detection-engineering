# Incident response SOPs

Standard operating procedures that link each analytics rule to the triage
steps, the playbook that automates containment, and the closing
classification. Severity targets: **High** acknowledge within 30 minutes and
contain within 2 hours; **Medium** acknowledge within 4 hours; **Low** review
within one business day.

## Rule to playbook map

| Rule | Severity | Enrichment (auto) | Containment | Trigger mode |
|---|---|---|---|---|
| `sec-4625-brute-force` | Medium | Enrich-IP-Reputation | Block-IP-NSG-Teams | auto when external IP and AbuseIPDB >= 80, else manual |
| `sec-4624-success-after-failures` | High | Enrich-IP-Reputation | Block-IP-NSG-Teams + Disable-User-Revoke-Sessions | Block auto; disable manual after user contact |
| `sec-4776-ntlm-password-spray` | Medium | - | Block-IP-NSG-Teams (if Workstation resolves to an IP) | manual |
| `signin-password-spray-by-ip` | Medium | Enrich-IP-Reputation | Named-location block in Conditional Access (manual) | enrichment auto |
| `signin-mfa-fatigue` | High | Enrich-IP-Reputation | Disable-User-Revoke-Sessions | manual, after confirming with the user |
| `signin-high-risk-successful` | High | Enrich-IP-Reputation | Disable-User-Revoke-Sessions | **auto** |
| `signin-impossible-travel` | Medium | Enrich-IP-Reputation | Disable-User-Revoke-Sessions | manual |
| `signin-from-threat-intel-ip` | High | Enrich-IP-Reputation (confirms the indicator) | Disable-User-Revoke-Sessions if sign-in succeeded | manual |
| `signin-legacy-authentication` | Medium | - | Conditional Access block + Disable-User if credential confirmed stolen | manual |
| `audit-global-admin-added` | High | - | remove role assignment (manual, PIM) | manual |
| `audit-conditional-access-policy-change` | High | - | restore policy from backup (manual) | manual |
| `audit-app-consent-grant` | High | - | revoke consent `Remove-MgOauth2PermissionGrant` (manual) | manual |
| `office-mailbox-forwarding-rule` | High | - | `Remove-InboxRule` / clear `ForwardingSmtpAddress` + Disable-User-Revoke-Sessions | manual |
| `office-mass-download` | Medium | - | Disable-User-Revoke-Sessions if account compromise; HR process if insider | manual |
| `azure-nsg-rule-opens-rdp-ssh` | High | - | delete the NSG rule (manual, `az network nsg rule delete`) | manual |
| `azure-keyvault-access-anomaly` | Medium | - | rotate the secrets read; disable the caller's app credential | manual |
| `azure-diagnostic-settings-deleted` | High | - | redeploy diagnostic setting from `deploy/`; investigate caller | manual |
| `sec-1102-security-log-cleared` | High | - | isolate host (Defender *Isolate device*) | manual |
| `sec-4720`, `sec-4728-4732`, `sec-4698`, `sec-7045`, `sec-4719` | Low-High | - | remove account / membership / task / service; isolate if combined | manual |
| `sec-4688-encoded-powershell` | High | - | Defender *Isolate device*; decode payload | manual |
| `sec-4648-explicit-credentials-lateral` | Medium | - | Disable-User-Revoke-Sessions (hybrid account) + reset on-prem password | manual |
| `mde-lsass-memory-dump` | High | - | Defender *Isolate device*; reset every account that logged on to the host | manual |
| `mde-lolbin-proxy-execution` | Medium | - | Defender *Isolate device* if payload confirmed | manual |
| `csl-firewall-beaconing` | Medium | Enrich-IP-Reputation (destination) | Block-IP-NSG-Teams (outbound rule variant) | manual |

Automation rules (configured in the workspace, not in this repo) run
`Enrich-IP-Reputation` first for every incident with an IP entity, then the
containment playbook where the trigger mode is *auto*.

## SOP-1: Credential attack against Windows (4625 / 4776 / 4624-after-failures)

1. **Triage (5 min).** Open the incident; read the AbuseIPDB comment. Confirm
   the source IP is external (`ipv4_is_private`) and not a scanner.
2. **Scope.** Run the hunt `hunt-sec-account-lockout-storm` and this query to
   see whether any account *succeeded* from the IP:
   ```kql
   SecurityEvent
   | where TimeGenerated > ago(24h)
   | where IpAddress == "<ip>" and EventID == 4624
   | project TimeGenerated, Computer, TargetUserName, LogonType
   ```
3. **Contain.** Run `Block-IP-NSG-Teams`. If a success exists, run
   `Disable-User-Revoke-Sessions` for the account (hybrid) and reset the
   on-prem password; check `sec-4648` and `sec-4720` incidents on the same host.
4. **Eradicate.** Verify why the host was reachable (NSG, VPN, exposed RDP);
   open a change to close it.
5. **Close.** Classification *TruePositive - SuspiciousActivity* when external
   and unexplained; *BenignPositive* for an authorised scanner; add the
   scanner IP to the rule exclusion via PR.

## SOP-2: Identity compromise (MFA fatigue, high-risk sign-in, impossible travel, TI IP)

1. **Triage.** Read enrichment comment; check `ConditionalAccessStatus` and
   `RiskEvents` in the alert's custom details.
2. **Contact the user** through a channel other than email (phone, Teams
   call). "Did you approve an MFA prompt at HH:MM?" For impossible travel ask
   about VPN usage.
3. **Contain.** Not reachable or answered "no": run
   `Disable-User-Revoke-Sessions`. For `signin-high-risk-successful` this is
   already automatic; verify the `user-contained` tag is present.
4. **Scope.** Run `hunt-signin-token-replay-same-session-many-ips` and check
   `AuditLogs` for MFA method registration, inbox rule creation
   (`office-mailbox-forwarding-rule`) and app consent in the last 24 hours.
5. **Recover.** Reset password, re-register MFA with the user in a call,
   re-enable the account, confirm risk is dismissed in Identity Protection.
6. **Close.** *TruePositive - Compromised account* or *BenignPositive* (user confirmed).

## SOP-3: Persistence on a Windows host (4720 / 4732 / 4698 / 7045 / 4719 / 1102)

1. **Triage.** Correlate: these rules group by Host; one incident with
   several of them in sequence (as in the sample data: 4720 -> 4732 -> 4719
   -> 1102 -> 4698 within five minutes) is an active intrusion, not admin work.
2. **Contain.** Isolate the device in Defender. Do not reboot (volatile evidence).
3. **Collect.** Export the AMA-collected events for the host (`SecurityEvent
   | where Computer == ...`), pull the Defender timeline, and capture the
   task XML / service binary path from custom details.
4. **Eradicate.** Delete the account, remove the group membership, delete the
   task/service, restore audit policy, and reset the credentials of the
   `SubjectUserName` that performed the changes.
5. **Close.** *TruePositive - Malware/Suspicious activity*; for a ticketed
   admin change, *BenignPositive* and reference the change number.

## SOP-4: Email and data exfiltration (forwarding rule, mass download, eDiscovery hunt)

1. **Triage.** For forwarding rules read `ForwardTargets` and `ExternalTarget`.
   For mass download read `SampleFiles` and `Sites`.
2. **Contain.** Remove the rule (`Remove-InboxRule -Identity ...`) or clear
   `ForwardingSmtpAddress`; run `Disable-User-Revoke-Sessions` if the user did
   not create it. For downloads, if the user is leaving, loop in HR before
   any action.
3. **Scope.** Message trace for mail already forwarded; SharePoint audit for
   files already downloaded.
4. **Close.** *TruePositive - Data exfiltration* / *BenignPositive* (policy violation handled by HR).

## SOP-5: Cloud control-plane changes (NSG, diagnostics deleted, Key Vault anomaly, CA policy, Global Admin)

1. **Triage.** Identify the `Caller` and `CallerIpAddress`; check for a
   change ticket with the same time window.
2. **Contain.** Revert the change: delete the NSG rule, redeploy the
   diagnostic setting from `deploy/`, re-enable the CA policy from backup,
   remove the role assignment. For Key Vault, rotate every secret in
   `SecretsSample` and disable the caller's credential.
3. **Scope.** `AzureActivity | where Caller == ... | where TimeGenerated > ago(7d)`
   for other changes by the same identity; `AuditLogs` for the same.
4. **Close.** *TruePositive* when no ticket and the caller denies; *BenignPositive*
   with ticket reference; feed any ticketed-but-unexpected pattern into the tuning guide.

## Evidence and hand-off

Every High incident gets a comment with: timeline (first/last event),
entities, playbooks run (the playbooks write these automatically), actions
taken by hand, and the closing classification reason. The workbook's
*Closed incident classification* tile is only as good as that discipline.
