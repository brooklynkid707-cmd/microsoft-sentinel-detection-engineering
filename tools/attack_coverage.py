#!/usr/bin/env python3
"""Generate a MITRE ATT&CK coverage matrix and a Navigator layer from the rules.

Reads every rule YAML (analytics rules and hunting queries), aggregates
``tactics`` x ``relevantTechniques`` and writes:

  * a Markdown matrix (techniques as rows, tactics as columns, cell = number
    of rules) plus a per-tactic summary and a per-technique rule index
  * an ATT&CK Navigator layer (v4.5 schema) where each technique's score is the
    number of rules that reference it, so the heat-map shows depth of coverage

Usage:
    python tools/attack_coverage.py --rules analytics-rules --hunting hunting-queries \
        --markdown docs/ATTACK-COVERAGE.md --navigator docs/navigator-layer.json
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sentinel_schema import TACTIC_DISPLAY, TACTIC_NAVIGATOR_ID, TACTICS  # noqa: E402

# Friendly names for the techniques referenced in this repository. Unknown ids
# still work; they just render without a name.
TECHNIQUE_NAMES = {
    "T1003": "OS Credential Dumping",
    "T1003.001": "LSASS Memory",
    "T1021": "Remote Services",
    "T1021.001": "Remote Desktop Protocol",
    "T1021.002": "SMB/Windows Admin Shares",
    "T1053": "Scheduled Task/Job",
    "T1053.005": "Scheduled Task",
    "T1059": "Command and Scripting Interpreter",
    "T1059.001": "PowerShell",
    "T1070": "Indicator Removal",
    "T1070.001": "Clear Windows Event Logs",
    "T1071": "Application Layer Protocol",
    "T1071.001": "Web Protocols",
    "T1078": "Valid Accounts",
    "T1078.002": "Domain Accounts",
    "T1078.004": "Cloud Accounts",
    "T1087": "Account Discovery",
    "T1087.002": "Domain Account",
    "T1098": "Account Manipulation",
    "T1098.003": "Additional Cloud Roles",
    "T1110": "Brute Force",
    "T1110.001": "Password Guessing",
    "T1110.003": "Password Spraying",
    "T1114": "Email Collection",
    "T1114.003": "Email Forwarding Rule",
    "T1136": "Create Account",
    "T1136.001": "Local Account",
    "T1136.003": "Cloud Account",
    "T1190": "Exploit Public-Facing Application",
    "T1218": "System Binary Proxy Execution",
    "T1218.005": "Mshta",
    "T1218.010": "Regsvr32",
    "T1218.011": "Rundll32",
    "T1484": "Domain or Tenant Policy Modification",
    "T1484.002": "Trust Modification",
    "T1498": "Network Denial of Service",
    "T1526": "Cloud Service Discovery",
    "T1528": "Steal Application Access Token",
    "T1530": "Data from Cloud Storage",
    "T1543": "Create or Modify System Process",
    "T1543.003": "Windows Service",
    "T1548": "Abuse Elevation Control Mechanism",
    "T1550": "Use Alternate Authentication Material",
    "T1552": "Unsecured Credentials",
    "T1552.001": "Credentials In Files",
    "T1555": "Credentials from Password Stores",
    "T1556": "Modify Authentication Process",
    "T1556.006": "Multi-Factor Authentication",
    "T1562": "Impair Defenses",
    "T1562.001": "Disable or Modify Tools",
    "T1562.007": "Disable or Modify Cloud Firewall",
    "T1562.008": "Disable or Modify Cloud Logs",
    "T1566": "Phishing",
    "T1567": "Exfiltration Over Web Service",
    "T1571": "Non-Standard Port",
    "T1573": "Encrypted Channel",
    "T1621": "Multi-Factor Authentication Request Generation",
    "T1649": "Steal or Forge Authentication Certificates",
    "T1027": "Obfuscated Files or Information",
    "T1048": "Exfiltration Over Alternative Protocol",
    "T1098.001": "Additional Cloud Credentials",
    "T1114.002": "Remote Email Collection",
    "T1134": "Access Token Manipulation",
    "T1204.002": "User Execution: Malicious File",
    "T1213": "Data from Information Repositories",
    "T1531": "Account Access Removal",
    "T1539": "Steal Web Session Cookie",
    "T1550.002": "Pass the Hash",
    "T1550.004": "Web Session Cookie",
    "T1558.003": "Kerberoasting",
    "T1562.002": "Disable Windows Event Logging",
    "T1566.001": "Spearphishing Attachment",
    "T1651": "Cloud Administration Command",
}


@dataclass
class RuleRef:
    """Minimal view of a rule used by the coverage generator."""

    name: str
    path: str
    kind: str
    tactics: list[str]
    techniques: list[str]
    severity: str = ""


@dataclass
class Coverage:
    """Aggregated technique/tactic counts."""

    rules: list[RuleRef] = field(default_factory=list)
    # technique -> tactic -> count
    matrix: dict[str, dict[str, int]] = field(default_factory=lambda: defaultdict(lambda: defaultdict(int)))
    # technique -> list of rule names
    by_technique: dict[str, list[str]] = field(default_factory=lambda: defaultdict(list))

    def add(self, rule: RuleRef) -> None:
        self.rules.append(rule)
        for technique in rule.techniques:
            self.by_technique[technique].append(rule.name)
            for tactic in rule.tactics:
                self.matrix[technique][tactic] += 1

    @property
    def tactics_used(self) -> list[str]:
        order = list(TACTIC_DISPLAY)  # kill-chain order
        used = {t for r in self.rules for t in r.tactics}
        return [t for t in order if t in used]

    def tactic_rule_count(self, tactic: str) -> int:
        return sum(1 for r in self.rules if tactic in r.tactics)

    def technique_rule_count(self, technique: str) -> int:
        return len(self.by_technique[technique])


def load_rules(dirs: list[Path]) -> list[RuleRef]:
    """Load rule YAML under each directory into ``RuleRef`` objects."""
    refs: list[RuleRef] = []
    for d in dirs:
        for path in sorted(d.rglob("*.yaml")):
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
            if not isinstance(doc, dict):
                continue
            refs.append(RuleRef(
                name=str(doc.get("name", path.stem)),
                path=str(path),
                kind=str(doc.get("kind", "Scheduled")),
                tactics=[t for t in doc.get("tactics", []) if t in TACTICS],
                techniques=[str(t) for t in doc.get("relevantTechniques", [])],
                severity=str(doc.get("severity", "")),
            ))
    return refs


def build_coverage(rules: list[RuleRef]) -> Coverage:
    cov = Coverage()
    for r in rules:
        cov.add(r)
    return cov


def _technique_sort_key(tid: str) -> tuple[int, int]:
    base, _, sub = tid.partition(".")
    return int(base[1:]), int(sub) if sub else 0


def render_markdown(cov: Coverage) -> str:
    """Render the coverage report as Markdown."""
    tactics = cov.tactics_used
    techniques = sorted(cov.matrix, key=_technique_sort_key)
    scheduled = [r for r in cov.rules if r.kind != "hunting"]
    hunting = [r for r in cov.rules if r.kind == "hunting"]

    lines: list[str] = []
    lines.append("# MITRE ATT&CK coverage")
    lines.append("")
    lines.append("_Generated by `tools/attack_coverage.py` - do not edit by hand._")
    lines.append("")
    lines.append(f"- Scheduled analytics rules: **{len(scheduled)}**")
    lines.append(f"- Hunting queries: **{len(hunting)}**")
    lines.append(f"- Tactics covered: **{len(tactics)}** / {len(TACTIC_DISPLAY)}")
    lines.append(f"- Distinct techniques (incl. sub-techniques): **{len(techniques)}**")
    lines.append("")
    lines.append("## Coverage by tactic")
    lines.append("")
    lines.append("| Tactic | Rules | Techniques |")
    lines.append("|---|---:|---:|")
    for t in tactics:
        tech_count = sum(1 for tech in techniques if cov.matrix[tech].get(t))
        lines.append(f"| {TACTIC_DISPLAY[t]} | {cov.tactic_rule_count(t)} | {tech_count} |")
    lines.append("")
    lines.append("## Technique x tactic matrix")
    lines.append("")
    lines.append("Cell value = number of rules (analytics + hunting) that map the technique under that tactic.")
    lines.append("")
    header = "| Technique | Name | " + " | ".join(TACTIC_DISPLAY[t] for t in tactics) + " | Total |"
    lines.append(header)
    lines.append("|---|---|" + "---:|" * (len(tactics) + 1))
    for tech in techniques:
        row = cov.matrix[tech]
        cells = [str(row.get(t, "") or "") for t in tactics]
        lines.append(
            f"| {tech} | {TECHNIQUE_NAMES.get(tech, '')} | " + " | ".join(cells)
            + f" | {cov.technique_rule_count(tech)} |"
        )
    lines.append("")
    lines.append("## Rules per technique")
    lines.append("")
    for tech in techniques:
        names = ", ".join(sorted(set(cov.by_technique[tech])))
        lines.append(f"- **{tech}** {TECHNIQUE_NAMES.get(tech, '')}: {names}")
    lines.append("")
    lines.append("## Gaps worth closing next")
    lines.append("")
    missing = [TACTIC_DISPLAY[t] for t in TACTIC_DISPLAY if t not in tactics]
    if missing:
        lines.append("Tactics with no rule yet: " + ", ".join(missing) + ".")
    else:
        lines.append("Every enterprise tactic has at least one rule.")
    lines.append("")
    return "\n".join(lines)


def render_navigator_layer(cov: Coverage, name: str = "Sentinel detection coverage") -> dict[str, Any]:
    """Build an ATT&CK Navigator layer (schema 4.5) from the coverage."""
    techniques: list[dict[str, Any]] = []
    max_score = max((cov.technique_rule_count(t) for t in cov.matrix), default=1)
    for tech in sorted(cov.matrix, key=_technique_sort_key):
        for tactic, count in cov.matrix[tech].items():
            techniques.append({
                "techniqueID": tech,
                "tactic": TACTIC_NAVIGATOR_ID[tactic],
                "score": count,
                "color": "",
                "comment": "; ".join(sorted(set(cov.by_technique[tech]))),
                "enabled": True,
                "metadata": [],
                "links": [],
                "showSubtechniques": "." in tech,
            })
    return {
        "name": name,
        "versions": {"attack": "15", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Rule counts per technique generated from analytics-rules/ and hunting-queries/.",
        "filters": {"platforms": ["Windows", "Azure AD", "Office 365", "IaaS", "SaaS"]},
        "sorting": 0,
        "layout": {"layout": "side", "aggregateFunction": "max", "showID": True, "showName": True,
                   "showAggregateScores": False, "countUnscored": False},
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {"colors": ["#ffffff", "#66b1ff", "#0f4c81"], "minValue": 0, "maxValue": max_score},
        "legendItems": [{"label": "rules mapped", "color": "#0f4c81"}],
        "metadata": [{"name": "scheduled_rules", "value": str(sum(1 for r in cov.rules if r.kind != 'hunting'))},
                     {"name": "hunting_queries", "value": str(sum(1 for r in cov.rules if r.kind == 'hunting'))}],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--rules", type=Path, default=Path("analytics-rules"))
    parser.add_argument("--hunting", type=Path, default=Path("hunting-queries"))
    parser.add_argument("--markdown", type=Path, default=Path("docs/ATTACK-COVERAGE.md"))
    parser.add_argument("--navigator", type=Path, default=Path("docs/navigator-layer.json"))
    args = parser.parse_args(argv)

    dirs = [d for d in (args.rules, args.hunting) if d.exists()]
    cov = build_coverage(load_rules(dirs))
    args.markdown.parent.mkdir(parents=True, exist_ok=True)
    args.markdown.write_text(render_markdown(cov), encoding="utf-8")
    args.navigator.write_text(json.dumps(render_navigator_layer(cov), indent=2), encoding="utf-8")
    print(f"rules loaded: {len(cov.rules)}")
    print(f"tactics covered: {len(cov.tactics_used)}/{len(TACTIC_DISPLAY)} -> {', '.join(cov.tactics_used)}")
    print(f"techniques covered: {len(cov.matrix)}")
    print(f"wrote {args.markdown} and {args.navigator}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
