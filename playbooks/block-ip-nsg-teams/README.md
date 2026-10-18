# Playbook: Block-IP-NSG-Teams

Containment playbook for network-sourced incidents (brute force, password
spray, beaconing, TI-listed sign-ins). For every IP entity on the incident it
adds an inbound **Deny** rule to a chosen NSG, posts a card to a Teams channel
and writes an audit comment on the incident.

## Trigger

`Microsoft Sentinel incident` (connector `azuresentinel`, path
`/incident-creation`). Attach it with an automation rule:

| Automation rule | Condition | Action |
|---|---|---|
| `Contain network attacker` | Analytics rule name contains `Brute force` **or** `Password spray` **or** `Beaconing` **or** `TI-listed` ; Severity = High | Run playbook `Block-IP-NSG-Teams` |

The playbook can also be run manually from the incident's **Actions** menu.

## Flow

```
Sentinel incident trigger
  -> Entities - Get IPs
  -> Initialize BlockedList
  -> For each IP
       -> If not RFC 1918 (10/8, 172.16/12, 192.168/16)
            -> HTTP PUT  Microsoft.Network/.../securityRules/Sentinel-Deny-<ip>  (managed identity)
            -> Append IP to BlockedList
  -> HTTP POST Teams incoming webhook (MessageCard with incident link)
  -> Add comment to incident (runs even if Teams failed)
```

Rule priority is `StartingPriority + random(0..899)` so repeated runs do not
collide; the NSG write is idempotent per IP because the rule name is derived
from the address.

## Connections

| Connection | Auth | Used by |
|---|---|---|
| `azuresentinel-Block-IP-NSG-Teams` | Managed identity | trigger, Get IPs, Add comment |
| ARM REST (`management.azure.com`) | Managed identity (HTTP action, `audience` set) | Create NSG rule |
| Teams incoming webhook | URL stored as `securestring` parameter | Post to Teams |

## Permissions required

| Identity | Role | Scope | Why |
|---|---|---|---|
| Playbook managed identity | **Microsoft Sentinel Responder** | Sentinel resource group | read incident, add comment |
| Playbook managed identity | **Network Contributor** | the target NSG (or its resource group) | write security rules |
| Deploying user | Logic App Contributor + Microsoft Sentinel Contributor | resource group | create the playbook and automation rule |

Grant the roles after deployment using the `playbookPrincipalId` output:

```bash
PRINCIPAL=$(az deployment group show -g rg-sentinel -n block-ip --query properties.outputs.playbookPrincipalId.value -o tsv)
az role assignment create --assignee-object-id "$PRINCIPAL" --assignee-principal-type ServicePrincipal \
  --role "Microsoft Sentinel Responder" --scope /subscriptions/<sub>/resourceGroups/rg-sentinel
az role assignment create --assignee-object-id "$PRINCIPAL" --assignee-principal-type ServicePrincipal \
  --role "Network Contributor" --scope <TargetNsgResourceId>
```

## Deploy

```bash
az deployment group create -g rg-sentinel -n block-ip \
  --template-file playbooks/block-ip-nsg-teams/azuredeploy.json \
  --parameters TargetNsgResourceId=/subscriptions/<sub>/resourceGroups/rg-lab/providers/Microsoft.Network/networkSecurityGroups/nsg-web \
               TeamsWebhookUrl="https://example.webhook.office.com/webhookb2/..."
```

## Safety notes

* RFC 1918 addresses are skipped so a misfired rule cannot block the internal
  network. Extend the condition for 100.64.0.0/10 or your VPN pool if needed.
* Rules are named `Sentinel-Deny-<ip>` so they are easy to find and remove.
  Pair with a weekly cleanup that deletes rules older than 30 days.
* The Teams step is allowed to fail without blocking the audit comment.
