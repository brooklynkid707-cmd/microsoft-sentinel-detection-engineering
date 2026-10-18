# Detection lifecycle

How a rule moves from an idea to a measured production detection in this
repository. Each stage has a concrete artefact and a gate.

```mermaid
flowchart LR
    A[1. Idea] --> B[2. Research + KQL]
    B --> C[3. Rule YAML]
    C --> D[4. Validate + lint + simulate]
    D --> E[5. Peer review PR]
    E --> F[6. Deploy to lab]
    F --> G[7. Tune on real data]
    G --> H[8. Promote + measure]
    H -->|FP rate, TTD, coverage gap| A
```

## 1. Idea

Sources, in order of how often they produce a rule worth keeping:

* an incident or a red-team finding that no rule caught
* an ATT&CK gap in `docs/ATTACK-COVERAGE.md` (tactics with zero rules, or a
  technique with only a hunting query)
* a new log source being onboarded (every new table should bring 2-3 rules)
* vendor advisories and threat reports (map the TTPs, not the IOCs)

Write the idea as one sentence that names the behaviour, the table and the
attacker goal, for example: *"detect a single external IP failing Entra
sign-ins across many users (SigninLogs) - password spray."*

## 2. Research and KQL

* Confirm the exact columns in the target table and how the event looks for
  a **true positive** and for the **common benign look-alike**. For 4648 that
  means capturing RunAs, PsExec and SCCM client traffic before writing the
  exclusion.
* Prototype in Log Analytics with a wide time range. Start from the
  narrowest filter (`EventID == 4625`) and add aggregation last.
* Prefer `has` / `has_any` on tokenised columns and `in~` for enum columns;
  the linter warns about `contains`.
* Decide what the *result row* represents: one row per entity-window is
  what becomes an alert, so the aggregation keys are the entities.

## 3. Rule YAML

Copy an existing rule from the same family and change the fields. Rules of
thumb enforced by `validate_rules.py`:

| Field | Rule |
|---|---|
| `id` | fresh UUID (`python -c "import uuid; print(uuid.uuid4())"`), never reused |
| `queryFrequency` / `queryPeriod` | period >= frequency; for `summarize ... bin()` rules period == frequency so each run sees one bucket; for `join` rules period = 2x frequency to avoid edge misses |
| `tactics` | Sentinel spelling: `CredentialAccess`, not `Credential Access` |
| `entityMappings` | every `columnName` must appear in the query; Account entities from a UPN use `Name` + `UPNSuffix` split |
| `alertDetailsOverride` | title must include the primary entity so the incident list is readable without opening it |
| `incidentConfiguration` | group by the entity an analyst would work (IP for spray, Account for identity) with a lookback that matches the attack's duration |
| `description` | say what fires, why it matters and the known false-positive sources |

## 4. Validate, lint, simulate

```bash
make validate   # schema, UUIDs, tactics, entity mappings, duplicates
make lint       # KQL brackets, pipes, has/contains, window sanity
make simulate   # runs the supported subset against samples/
make test       # pytest: fixtures + shipped rules
```

If the rule's KQL is in the simulator subset, add a planted event to
`scripts/generate_sample_data.py` and an assertion to `tests/test_simulate.py`
so the detection logic has a regression test. If it is not (joins, mv-expand,
serialize), say so in the PR and attach a screenshot of the Log Analytics
result instead.

## 5. Peer review

Checklist for the reviewer:

- [ ] Can I tell from the title and description what to do when it fires?
- [ ] Does the threshold have a justification (baseline numbers or an attack tool default)?
- [ ] Are the exclusions specific (parent process path, UPN list) rather than broad (`!contains "admin"`)?
- [ ] Is the severity consistent with the SOP in `incident-response-sops.md`?
- [ ] Does `docs/ATTACK-COVERAGE.md` show the new technique?
- [ ] Does `deploy/generated/` match (CI fails if not)?

## 6. Deploy to lab

Merging to `main` deploys through the GitHub environment `sentinel-prod`.
For a lab the environment protection rule is a single reviewer; for a real
tenant require two and restrict the branch.

New rules ship **enabled** but with `createIncident: true` only after tuning;
for the first week set `incidentConfiguration.createIncident: false` on noisy
candidates so alerts accumulate in `SecurityAlert` without paging anyone.

## 7. Tune

Use the workbook's *Top 10 firing rules* and *Closed incident classification*
tiles plus this query to find rules that need attention:

```kql
SecurityIncident
| where TimeGenerated > ago(30d)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| where Status == "Closed"
| mv-expand RuleId = RelatedAnalyticRuleIds
| summarize Total = count(),
            FalsePositive = countif(Classification in ("FalsePositive", "BenignPositive")),
            TruePositive = countif(Classification == "TruePositive")
    by tostring(RuleId), Title
| extend FPRate = round(100.0 * FalsePositive / Total, 1)
| sort by FPRate desc
```

Tuning options, from least to most risky:

1. **Add an exclusion** for the specific benign source (UPN, parent process, IP, app id).
2. **Raise the threshold** only when the benign and malicious distributions do not overlap.
3. **Add a second condition** (e.g. require `ExternalTarget == true` on forwarding rules).
4. **Downgrade to a hunting query** when the signal is useful but cannot be made alert-worthy.

Each tuning change bumps `version` and is explained in the PR; the tuning
guide records per-rule decisions.

## 8. Measure

| Metric | Source | Target |
|---|---|---|
| False-positive rate per rule | query above | < 25% for High, < 50% for Medium |
| Mean time to acknowledge / resolve | workbook MTTA/MTTR tile | MTTA < 30 min for High |
| Coverage | `docs/ATTACK-COVERAGE.md`, Navigator layer | every tactic with at least one analytics rule |
| Rules that never fire | workbook *Rule activity* tile | investigate after 90 days: broken data source, wrong threshold, or genuinely rare |

Rules that fail their target go back to step 1 with the data attached.
