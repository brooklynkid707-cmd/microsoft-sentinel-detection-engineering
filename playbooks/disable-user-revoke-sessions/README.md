# Playbook: Disable-User-Revoke-Sessions

Identity containment for account-compromise incidents (MFA fatigue, high-risk
sign-in, successful logon after brute force, impossible travel confirmed by
the user as "not me"). For every Account entity it disables the Entra ID user
and revokes every refresh token so existing sessions die within minutes, then
records the outcome on the incident and tags it `user-contained`.

## Trigger

`Microsoft Sentinel incident` (connector `azuresentinel`, path
`/incident-creation`).

Recommended automation rules:

| Automation rule | Condition | Action |
|---|---|---|
| `Auto-contain high-risk sign-in` | Analytics rule name = `Entra ID - Successful sign-in flagged high risk by Identity Protection` | Run playbook |
| `Contain MFA fatigue (manual)` | none - run from the incident Actions menu after the analyst confirms with the user | Run playbook |

Keep auto-containment limited to rules with near-zero false-positive rates.
Everything else should be an analyst-initiated run.

## Flow

```
Sentinel incident trigger
  -> Entities - Get Accounts
  -> For each Account
       -> Compose UPN  (Name@UPNSuffix)
       -> If UPN not in ExcludedUPNs and UPNSuffix present (cloud account)
            -> PATCH https://graph.microsoft.com/v1.0/users/{upn}  { accountEnabled: false }
            -> POST  https://graph.microsoft.com/v1.0/users/{upn}/revokeSignInSessions
            -> append result
          else append "skipped"
  -> Add comment to incident with every result
  -> Add tag "user-contained"
```

Accounts without a `UPNSuffix` (on-prem-only identities from SecurityEvent)
are skipped; disable those through AD, not Graph.

## Connections

| Connection | Auth | Used by |
|---|---|---|
| `azuresentinel-Disable-User-Revoke-Sessions` | Managed identity | trigger, Get Accounts, comment, tag |
| Microsoft Graph (HTTP action, `audience: https://graph.microsoft.com`) | Managed identity | disable user, revoke sessions |

No Entra ID connector / user credential is needed; the managed identity is
granted Graph **application** permissions directly.

## Permissions required

| Identity | Permission | Why |
|---|---|---|
| Playbook managed identity | Microsoft Sentinel Responder (RBAC, Sentinel RG) | read incident, comment, tag |
| Playbook managed identity | Graph app permission **User.EnableDisableAccount.All** | `accountEnabled` PATCH |
| Playbook managed identity | Graph app permission **User.RevokeSessions.All** | `revokeSignInSessions` |
| Playbook managed identity | Graph app permission **User.Read.All** | resolve the user object |

Grant Graph application permissions with PowerShell (Global Admin or
Privileged Role Admin once, at deploy time):

```powershell
Connect-MgGraph -Scopes "AppRoleAssignment.ReadWrite.All","Application.Read.All"
$mi    = Get-MgServicePrincipal -Filter "displayName eq 'Disable-User-Revoke-Sessions'"
$graph = Get-MgServicePrincipal -Filter "appId eq '00000003-0000-0000-c000-000000000000'"
foreach ($perm in "User.EnableDisableAccount.All","User.RevokeSessions.All","User.Read.All") {
  $role = $graph.AppRoles | Where-Object { $_.Value -eq $perm }
  New-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $mi.Id -PrincipalId $mi.Id -ResourceId $graph.Id -AppRoleId $role.Id
}
```

Important: Graph refuses to disable users who hold a privileged directory
role unless the caller also holds a role such as Privileged Authentication
Administrator. Keep that boundary - an automated playbook should not be able
to lock out Global Administrators. Put the break-glass account in
`ExcludedUPNs`.

## Deploy

```bash
az deployment group create -g rg-sentinel -n disable-user \
  --template-file playbooks/disable-user-revoke-sessions/azuredeploy.json \
  --parameters ExcludedUPNs="breakglass@example.com,svc-sentinel@example.com"
```
