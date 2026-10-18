# Cost note: ingestion and what this rule set needs

Sentinel cost is almost entirely **ingestion** (GB/day into Log Analytics,
plus the Sentinel per-GB charge on top). Rules themselves are free to run
within fair use; what you pay for is the data they read. The figures below
are order-of-magnitude planning numbers, not a quote - check the pricing
page for your region and the current free-tier allowances.

## Volume drivers for the tables used here

| Table | Typical volume | What drives it | Cheap levers |
|---|---|---|---|
| `SecurityEvent` | 0.2-1 GB/day per *busy* domain controller; 20-100 MB/day per member server at the **Common** tier | 4624/4634/4672 on DCs, 4688 everywhere once enabled | choose `Common` over `All`; a DCR transform `where EventID != 4634` drops logoffs (~15%) that no rule here uses |
| `Event` (System 7045 only) | negligible | one row per service install | already filtered by xPath |
| `SigninLogs` | ~1 KB per sign-in; a 1,000-user tenant is 50-300 MB/day | interactive sign-ins | nothing to cut - every rule needs them |
| `NonInteractiveUserSignInLogs` | 5-10x `SigninLogs` | token refreshes by Office clients | **off by default in `entra-diagnostics.bicep`**; enable only if hunting token replay at scale |
| `AuditLogs` | small (10-50 MB/day) | directory changes | keep |
| `OfficeActivity` | 50-500 MB/day for 1,000 users | SharePoint file operations dominate | the connector is all-or-nothing per workload; Exchange + SharePoint are needed, Teams can be skipped |
| `AzureActivity` | small | control-plane writes | keep |
| `AzureDiagnostics` (Key Vault AuditEvent) | small unless an app polls secrets | per-vault | keep; the anomaly rule is what catches the pollers |
| `DeviceProcessEvents` | 1-3 MB/day per endpoint | every process start | Defender XDR connector; consider **basic logs** tier if only hunting |
| `CommonSecurityLog` | the big one: 1-10+ GB/day for a perimeter firewall | every allowed session | send only `allow` sessions from the internal zone outbound; drop DNS/NTP at the forwarder; or route to a **basic logs** table and keep the beaconing rule as a scheduled hunt |

## Lab sizing

The lab this repo is built against (one Windows Server 2022 at the Common
tier, one small Entra tenant, Azure Activity) ingests well under **0.5 GB/day**,
which sits inside the Log Analytics free allowance plus the Sentinel free
trial for the first 31 days, and remains in the low tens of dollars per
month after that. `deploy/main.bicep` sets `dailyQuotaGb: 2` as a safety
cap: when the cap is hit, ingestion stops until midnight UTC and Sentinel
raises its own "data cap reached" alert.

## Detection cost per rule

Rules that scan a full day (`queryPeriod: P1D`) read far more data per run
than hourly rules; the two here are `signin-impossible-travel` and
`csl-firewall-beaconing`. Their hourly runs over a 1-day window multiply the
query volume by 24 compared with an hourly window. Both are justified by the
logic (travel pairs and beacon timing need the long window) but on a large
`CommonSecurityLog` set the beaconing rule should become an NRT-free
**daily** scheduled rule or a hunt.

`signin-from-threat-intel-ip` uses `queryPeriod: P14D` because indicators
need a long lookback, but it filters `SigninLogs` to one hour inside the
query, so the scanned volume is small.

## Retention

Sentinel includes 90 days of interactive retention. The rules need at most
14 days (`queryPeriod` maximum). The hunts use up to 30 days. Anything older
is for investigations and compliance; move it to **long-term retention**
(archive) which is roughly 10x cheaper per GB per month than interactive.

## Commitment tiers

Once sustained ingestion crosses ~100 GB/day, commitment tiers for both
Log Analytics and Sentinel cut the per-GB price materially. Below that, pay-as-you-go
with a daily cap is the right choice for a lab or a small SOC.
