# Playbook: Enrich-IP-Reputation

Enrichment playbook that runs on **every** new incident with an IP entity.
It queries AbuseIPDB for each address, posts a reputation table as an
incident comment, and when any address scores at or above the threshold it
raises the incident to High and tags it `malicious-ip` so triage can sort by
it.

## Trigger

`Microsoft Sentinel incident` (connector `azuresentinel`, path
`/incident-creation`).

| Automation rule | Condition | Order | Action |
|---|---|---|---|
| `Enrich IPs on creation` | Incident contains an IP entity | 1 (before containment rules) | Run playbook `Enrich-IP-Reputation` |

Run it first so the comment is already there when the analyst opens the
incident and before any containment playbook decides what to block.

## Flow

```
Sentinel incident trigger
  -> Entities - Get IPs
  -> Initialize Rows (HTML table rows), MaxScore
  -> For each IP (sequential, to respect the API rate limit)
       -> GET https://api.abuseipdb.com/api/v2/check?ipAddress=..&maxAgeInDays=90&verbose=true
            (Key header from secure parameter; action inputs marked secure so the key never shows in run history)
       -> Parse JSON
       -> Append table row; track highest abuseConfidenceScore
       -> on lookup failure: append a "lookup failed" row instead
  -> Add comment to incident (HTML table + max score)
  -> If MaxScore >= MaliciousThreshold: Update incident -> severity High, tags malicious-ip, abuseipdb-<score>
```

## Connections

| Connection | Auth | Used by |
|---|---|---|
| `azuresentinel-Enrich-IP-Reputation` | Managed identity | trigger, Get IPs, comment, update |
| AbuseIPDB REST API | API key in `Key` header (securestring parameter) | reputation lookup |

## Permissions required

| Identity | Role / key | Why |
|---|---|---|
| Playbook managed identity | **Microsoft Sentinel Responder** on the Sentinel resource group | read incident, comment, change severity, add tags |
| AbuseIPDB account | API key (free tier: 1,000 checks/day) | lookups |

The playbook does not need any Azure permission beyond Sentinel Responder.
For production, store the key in Key Vault and reference it with the Key
Vault connector instead of a template parameter; the parameter form is used
here so the template deploys with one command.

## Deploy

```bash
az deployment group create -g rg-sentinel -n enrich-ip \
  --template-file playbooks/enrich-ip-reputation/azuredeploy.json \
  --parameters AbuseIPDBApiKey="<key>" MaliciousThreshold=80
```

## Notes

* Private addresses return score 0 from AbuseIPDB; they are harmless to look
  up but waste quota. Add an `If` on the address prefix if the quota matters.
* The same pattern works for VirusTotal (`/api/v3/ip_addresses/{ip}`) or
  GreyNoise - only the HTTP action and the parsed fields change.
