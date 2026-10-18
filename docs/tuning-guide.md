# Tuning guide: false-positive handling per rule

Every rule ships with the thresholds that worked in a lab of one Windows
Server 2022 host and a small Entra tenant. This guide lists, for each rule,
the benign sources that will fire it in a real environment and the
recommended tuning knob. Knobs are listed from safest to riskiest. "Exclude"
means edit the exclusion list in the rule's KQL and bump `version`.

## Windows Security Events

| Rule | Common false positives | Tuning knob |
|---|---|---|
| `sec-4625-brute-force` | vulnerability scanners with stale creds; monitoring systems probing SMB; users with a saved wrong password on a mapped drive (1 account, hundreds of failures) | 1) exclude scanner IPs; 2) add `DistinctAccounts >= 2` for the single-account/mapped-drive case and route it to the lockout hunt instead; 3) raise `FailedAttempts` to 50 on internet-facing jump hosts |
| `sec-4624-success-after-failures` | a user mistyping their password repeatedly then succeeding - usually under 10 failures and from an internal IP | 1) keep `failureThreshold` at 10; 2) add `where not(ipv4_is_private(IpAddress))` for an external-only variant at High and keep the internal one at Medium |
| `sec-4720-local-account-created` | provisioning systems (SCCM task sequences, Intune, HR-driven IAM) | exclude the provisioning service account in `SubjectUserName` |
| `sec-4728-4732-privileged-group-add` | ticketed admin changes; group membership managed by PIM/Entitlement Management (shows as a service account) | exclude the IAM service account; do **not** remove groups from the list - add a `GroupTier` column and lower severity for tier-2 groups instead |
| `sec-1102-security-log-cleared` | log rotation by a SIEM agent that clears after collection (rare); forensic workstation resets | exclude by `Computer` only for the forensic VLAN; never by account |
| `sec-4688-encoded-powershell` | SCCM / Intune (already excluded by parent), some backup and monitoring agents, developers running `-EncodedCommand` from VS Code tasks | 1) add parent paths to the exclusion; 2) tighten the Base64 length from 20 to 100 if short encoded strings are common |
| `sec-4698-scheduled-task-created` | software installers creating update tasks (Adobe, Google, Microsoft Edge); admins creating tasks via GPO (SubjectUserName ends with `$` - already excluded) | 1) extend the `TaskName !startswith` list with `\GoogleSystem\`, `\Adobe`, `\MicrosoftEdgeUpdate`; 2) require `RunAsUser` to be `S-1-5-18` (SYSTEM) for a high-severity variant |
| `sec-7045-new-service-installed` | Defender platform updates (excluded), driver installs, Windows Update medic (excluded), 8-16 char random names used by *legitimate* vendors (e.g. `AGMService`) | the regex branch is the noisy one; tighten to `^[a-z0-9]{8,16}$` (lower-case only) or require the path branch too |
| `sec-4648-explicit-credentials-lateral` | admins using RunAs to manage many servers; SCCM client (excluded); backup software authenticating to each target | 1) exclude backup service accounts; 2) raise `DistinctTargets` to 10 for the admin VLAN; 3) add `where SubjectUserName !startswith "adm-"` for a non-admin-only High variant |
| `sec-4776-ntlm-password-spray` | RDS farms and print servers validating many users via NTLM legitimately - but with Status `0x0`, so they do not match; an app with a bad service password hitting many accounts is rare | 1) `DistinctAccounts` 10 -> 20; 2) `AttemptsPerAccount <= 3` can be relaxed to 5 for slow sprays |
| `sec-4719-audit-policy-changed` | GPO refresh (machine account, already excluded); security baseline tooling run by an admin | exclude the baseline tool's service account; alternatively alert only on `%%8448`/`%%8450` with no corresponding `%%8449`/`%%8451` in the same minute |

## Entra ID sign-in logs

| Rule | Common false positives | Tuning knob |
|---|---|---|
| `signin-impossible-travel` | VPN egress switching between regions; mobile carriers routing through a distant NAT; cloud proxies (Zscaler, Netskope) with global POPs; Microsoft's own geolocation errors | 1) fill `KnownEgressIPs`; 2) raise `MinDistanceKm` to 1000; 3) exclude `UserAgent has "Zscaler"` style proxies; last resort raise `MaxSpeedKmh` |
| `signin-mfa-fatigue` | users ignoring prompts from an app re-authenticating in the background (Outlook mobile after a password change) - these are mostly `Timeout`, not `Denied` | require `Denied >= 3` rather than total prompts; raise `PromptThreshold` to 15 |
| `signin-legacy-authentication` | MFP scanners, ticketing systems, legacy LOB apps using SMTP AUTH / EWS | exclude by UPN (service mailboxes list in the rule); every exclusion should have an owner and a migration date |
| `signin-from-threat-intel-ip` | low-quality feeds listing cloud provider ranges or VPN exit nodes that employees use | 1) raise `MinConfidence` to 70; 2) filter `ThreatType !in ("Proxy", "WatchList")`; 3) prefer a curated feed over bulk OSINT |
| `signin-password-spray-by-ip` | corporate NAT with many users mistyping after a password-expiry day; B2B partner tenant proxies (`#EXT#` excluded); Microsoft service IPs performing token refresh | 1) exclude corporate egress IPs; 2) raise `DistinctUsers` to 20; 3) add `ResultType == "50126"` only (drop locked/expired codes) for a tighter variant |
| `signin-high-risk-successful` | Identity Protection "unfamiliar sign-in properties" for staff who travel - still worth a call | none in the rule; tune Conditional Access to block high-risk sign-ins so this rule fires only when CA is bypassed |

## Entra ID audit logs

| Rule | Common false positives | Tuning knob |
|---|---|---|
| `audit-global-admin-added` | PIM activations by the on-call admin (several per day) | add an `IsPIMActivation` column (`OperationName has "PIM activation"`) and lower that case to Medium; keep permanent assignments at High |
| `audit-conditional-access-policy-change` | policy pipelines (Terraform, Graph scripts) running as a service principal | exclude `InitiatedByApp` for the pipeline identity; alert on any *user*-initiated change regardless |
| `audit-app-consent-grant` | first-party Microsoft apps and widely used SaaS (Zoom, Slack) consented by users with `User.Read` only | the rule already requires high-risk scopes; additionally exclude verified publisher apps by `AppObjectId` after review |

## Office 365

| Rule | Common false positives | Tuning knob |
|---|---|---|
| `office-mailbox-forwarding-rule` | users forwarding to a personal address against policy (true positive from a policy view); shared-mailbox forwards to internal distribution lists (`ExternalTarget == false`) | auto-close `ExternalTarget == false` with an automation rule; keep external at High |
| `office-mass-download` | new OneDrive sync client on a new laptop (`FileSyncDownloadedFull`, UserAgent `OneDriveSync`); backup/migration tools; eDiscovery exports | 1) exclude `UserAgents has "OneDriveSync"` **only** when `Operation == "FileSyncDownloadedFull"`; 2) raise `DownloadThreshold` to 250 for engineering sites; 3) scope to sensitive sites by `Site_Url` |

## Azure

| Rule | Common false positives | Tuning knob |
|---|---|---|
| `azure-nsg-rule-opens-rdp-ssh` | lab subscriptions where RDP from the internet is the norm; Bastion deployments writing a rule for `AzureBastionSubnet` (source is the Bastion subnet, not `*`, so not matched) | exclude lab subscriptions by `SubscriptionId`; never exclude by caller |
| `azure-keyvault-access-anomaly` | new deployment pipelines (first-time caller); secret rotation jobs listing all secrets once a month | 1) exclude the pipeline's `identity_claim_appid_g`; 2) raise `NewCallerFloor` to 10; 3) extend baseline to 30 days where rotation is monthly |
| `azure-diagnostic-settings-deleted` | resource decommissioning deletes the setting as a side effect | require that no `Microsoft.Resources/.../delete` for the parent resource exists with the same `CorrelationId` - implement as a leftanti join once the pattern is confirmed |

## Defender for Endpoint

| Rule | Common false positives | Tuning knob |
|---|---|---|
| `mde-lsass-memory-dump` | crash-dump tooling run by support (`procdump -ma lsass` is still a dump); EDR vendors' own collectors | exclude by `InitiatingProcessFileName` for the support tool, never by account |
| `mde-lolbin-proxy-execution` | software installers using `msiexec /i https://...`; printer drivers via `rundll32 printui.dll`; `certutil -urlcache` used by some updaters | add parent/child pairs to the exclusions; add `rundll32.exe ... printui.dll` to the known-good `not()` clause |

## Firewall

| Rule | Common false positives | Tuning knob |
|---|---|---|
| `csl-firewall-beaconing` | update checkers, telemetry agents, monitoring probes, NTP (excluded), video-conference keep-alives | 1) fill `AllowedDestinations` with known SaaS ranges; 2) require `TotalSentBytes` above a floor to drop keep-alives; 3) lower `MaxJitterPct` to 5 |

## Process

* A tuning change is a PR like any other: bump `version`, explain the data
  that justified it, and add a planted negative case to the sample generator
  when the simulator supports the rule.
* Exclusions are reviewed quarterly. Each one should name an owner; if nobody
  claims it, remove it and see what fires.
* Never tune by raising severity thresholds in automation rules; fix the rule.
