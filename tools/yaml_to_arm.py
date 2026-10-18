#!/usr/bin/env python3
"""Convert Sentinel rule YAML into deployable ARM resources.

Two outputs are produced from the same rule set:

  * an ARM template whose ``resources`` are
    ``Microsoft.OperationalInsights/workspaces/providers/alertRules`` objects
    (deployable on its own with ``az deployment group create``)
  * a plain JSON array of ``{ruleId, kind, properties}`` objects that the Bicep
    module ``deploy/modules/analytics-rules.bicep`` loads with
    ``loadJsonContent()`` and iterates over

The field mapping follows the Azure-Sentinel repository conversion:
``triggerOperator: gt`` -> ``GreaterThan``, ``tactics`` and
``relevantTechniques`` are passed through, ``incidentConfiguration`` and
``alertDetailsOverride`` are copied when present, and a 5-hour suppression
window is disabled by default (matching the portal defaults).

Usage:
    python tools/yaml_to_arm.py --rules analytics-rules \
        --out deploy/generated/analytics-rules.json \
        --bicep-array deploy/generated/rules-array.json \
        --hunting hunting-queries --hunting-array deploy/generated/hunting-array.json

Hunting queries are not alertRules; they become ``savedSearches`` objects
(category "Hunting Queries") for ``deploy/modules/hunting-queries.bicep``.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import yaml

API_VERSION = "2023-02-01-preview"
TRIGGER_OPERATOR_MAP = {"gt": "GreaterThan", "lt": "LessThan", "eq": "Equal", "ne": "NotEqual"}


def _entity_mappings(rule: dict[str, Any]) -> list[dict[str, Any]]:
    """Normalise entity mappings into the ARM shape."""
    out: list[dict[str, Any]] = []
    for mapping in rule.get("entityMappings", []) or []:
        out.append({
            "entityType": mapping["entityType"],
            "fieldMappings": [
                {"identifier": fm["identifier"], "columnName": fm["columnName"]}
                for fm in mapping.get("fieldMappings", [])
            ],
        })
    return out


def _incident_configuration(rule: dict[str, Any]) -> dict[str, Any]:
    cfg = rule.get("incidentConfiguration") or {}
    grouping = cfg.get("groupingConfiguration") or {}
    return {
        "createIncident": bool(cfg.get("createIncident", True)),
        "groupingConfiguration": {
            "enabled": bool(grouping.get("enabled", False)),
            "reopenClosedIncident": bool(grouping.get("reopenClosedIncident", False)),
            "lookbackDuration": grouping.get("lookbackDuration", "PT5H"),
            "matchingMethod": grouping.get("matchingMethod", "AllEntities"),
            "groupByEntities": grouping.get("groupByEntities", []),
            "groupByAlertDetails": grouping.get("groupByAlertDetails", []),
            "groupByCustomDetails": grouping.get("groupByCustomDetails", []),
        },
    }


def rule_to_properties(rule: dict[str, Any]) -> dict[str, Any]:
    """Map one YAML rule document to ``alertRules`` resource ``properties``."""
    if rule.get("kind") == "hunting":
        raise ValueError("hunting queries are saved searches, not alertRules")
    props: dict[str, Any] = {
        "displayName": rule["name"],
        "description": rule.get("description", "").strip(),
        "severity": rule["severity"],
        "enabled": bool(rule.get("enabled", True)),
        "query": rule["query"].strip() + "\n",
        "queryFrequency": rule["queryFrequency"],
        "queryPeriod": rule["queryPeriod"],
        "triggerOperator": TRIGGER_OPERATOR_MAP[rule["triggerOperator"]],
        "triggerThreshold": int(rule["triggerThreshold"]),
        "suppressionDuration": "PT5H",
        "suppressionEnabled": False,
        "tactics": list(rule.get("tactics", [])),
        "techniques": list(rule.get("relevantTechniques", [])),
        "alertRuleTemplateName": None,
        "templateVersion": rule.get("version", "1.0.0"),
        "incidentConfiguration": _incident_configuration(rule),
        "eventGroupingSettings": rule.get("eventGroupingSettings") or {"aggregationKind": "SingleAlert"},
        "entityMappings": _entity_mappings(rule),
    }
    if rule.get("customDetails"):
        props["customDetails"] = dict(rule["customDetails"])
    if rule.get("alertDetailsOverride"):
        props["alertDetailsOverride"] = dict(rule["alertDetailsOverride"])
    return props


def rule_to_arm_resource(rule: dict[str, Any]) -> dict[str, Any]:
    """Build a full ARM resource object for one rule."""
    return {
        "type": "Microsoft.OperationalInsights/workspaces/providers/alertRules",
        "apiVersion": API_VERSION,
        "name": f"[concat(parameters('workspaceName'), '/Microsoft.SecurityInsights/', '{rule['id']}')]",
        "kind": rule.get("kind", "Scheduled"),
        "properties": rule_to_properties(rule),
    }


def build_template(rules: list[dict[str, Any]]) -> dict[str, Any]:
    """Assemble an ARM template from a list of rule documents."""
    return {
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
        "contentVersion": "1.0.0.0",
        "metadata": {"generator": "tools/yaml_to_arm.py", "ruleCount": len(rules)},
        "parameters": {
            "workspaceName": {
                "type": "string",
                "metadata": {"description": "Name of the Log Analytics workspace that has Sentinel enabled"},
            }
        },
        "resources": [rule_to_arm_resource(r) for r in rules],
        "outputs": {"deployedRuleIds": {"type": "array", "value": [r["id"] for r in rules]}},
    }


def build_bicep_array(rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Plain objects consumed by the Bicep module via ``loadJsonContent``."""
    return [
        {"ruleId": r["id"], "kind": r.get("kind", "Scheduled"), "properties": rule_to_properties(r)}
        for r in rules
    ]


def build_hunting_array(queries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Objects consumed by ``deploy/modules/hunting-queries.bicep`` (saved searches)."""
    out: list[dict[str, Any]] = []
    for q in queries:
        out.append({
            "id": q["id"],
            "displayName": q["name"],
            "description": " ".join(str(q.get("description", "")).split())[:1024],
            "query": q["query"].strip() + "\n",
            "tactics": ",".join(q.get("tactics", [])),
            "techniques": ",".join(q.get("relevantTechniques", [])),
        })
    return out


def load_hunting(hunting_dir: Path) -> list[dict[str, Any]]:
    """Load every ``kind: hunting`` document under ``hunting_dir``."""
    docs: list[dict[str, Any]] = []
    if not hunting_dir.exists():
        return docs
    for path in sorted(hunting_dir.rglob("*.yaml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and doc.get("kind") == "hunting":
            docs.append(doc)
    return docs


def load_rules(rules_dir: Path) -> list[dict[str, Any]]:
    """Load every Scheduled/NRT rule under ``rules_dir`` (skips hunting)."""
    docs: list[dict[str, Any]] = []
    for path in sorted(rules_dir.rglob("*.yaml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and doc.get("kind") != "hunting":
            docs.append(doc)
    return docs


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--rules", type=Path, default=Path("analytics-rules"))
    parser.add_argument("--out", type=Path, default=Path("deploy/generated/analytics-rules.json"))
    parser.add_argument("--bicep-array", type=Path, default=Path("deploy/generated/rules-array.json"))
    parser.add_argument("--hunting", type=Path, default=Path("hunting-queries"))
    parser.add_argument("--hunting-array", type=Path, default=Path("deploy/generated/hunting-array.json"))
    args = parser.parse_args(argv)

    rules = load_rules(args.rules)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(build_template(rules), indent=2), encoding="utf-8")
    args.bicep_array.parent.mkdir(parents=True, exist_ok=True)
    args.bicep_array.write_text(json.dumps(build_bicep_array(rules), indent=2), encoding="utf-8")
    print(f"converted {len(rules)} rules -> {args.out} ({args.out.stat().st_size:,} bytes)")
    print(f"bicep array -> {args.bicep_array}")
    hunting = load_hunting(args.hunting)
    args.hunting_array.write_text(json.dumps(build_hunting_array(hunting), indent=2), encoding="utf-8")
    print(f"converted {len(hunting)} hunting queries -> {args.hunting_array}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
