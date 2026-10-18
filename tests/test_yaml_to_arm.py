"""Converter tests: output is ARM-shaped and round-trips the YAML content."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from tools import yaml_to_arm as y2a


def test_template_is_arm_shaped(rules_dir: Path) -> None:
    rules = y2a.load_rules(rules_dir)
    template = y2a.build_template(rules)
    assert template["$schema"].startswith("https://schema.management.azure.com/")
    assert template["contentVersion"] == "1.0.0.0"
    assert "workspaceName" in template["parameters"]
    assert len(template["resources"]) == len(rules) >= 20
    for res in template["resources"]:
        assert res["type"] == "Microsoft.OperationalInsights/workspaces/providers/alertRules"
        assert res["apiVersion"] == y2a.API_VERSION
        assert res["name"].startswith("[concat(parameters('workspaceName'), '/Microsoft.SecurityInsights/', '")
        assert res["kind"] == "Scheduled"
        props = res["properties"]
        for key in ("displayName", "severity", "query", "queryFrequency", "queryPeriod",
                    "triggerOperator", "triggerThreshold", "tactics", "techniques",
                    "entityMappings", "incidentConfiguration", "eventGroupingSettings"):
            assert key in props, f"{res['name']} missing {key}"
        assert props["triggerOperator"] in {"GreaterThan", "LessThan", "Equal", "NotEqual"}
        assert props["severity"] in {"Informational", "Low", "Medium", "High"}
        assert isinstance(props["triggerThreshold"], int)
        assert props["query"].strip()


def test_output_is_json_serialisable_and_contains_every_rule(rules_dir: Path, tmp_path: Path) -> None:
    out = tmp_path / "rules.json"
    arr = tmp_path / "arr.json"
    hunt = tmp_path / "hunt.json"
    assert y2a.main(["--rules", str(rules_dir), "--out", str(out), "--bicep-array", str(arr),
                     "--hunting", str(rules_dir.parent / "hunting-queries"), "--hunting-array", str(hunt)]) == 0
    template = json.loads(out.read_text())
    ids = {r["name"].split("', '")[-1].rstrip("')]") for r in template["resources"]}
    yaml_ids = {yaml.safe_load(p.read_text())["id"] for p in rules_dir.glob("*.yaml")}
    assert ids == yaml_ids
    assert set(template["outputs"]["deployedRuleIds"]["value"]) == yaml_ids
    bicep_array = json.loads(arr.read_text())
    assert {e["ruleId"] for e in bicep_array} == yaml_ids
    hunting = json.loads(hunt.read_text())
    assert len(hunting) >= 10
    assert all(h["tactics"] and h["techniques"] and h["query"] for h in hunting)


def test_trigger_operator_mapping_and_optional_blocks() -> None:
    rule = {
        "id": "7b8f3c1a-6666-4e2d-9a3b-0c1d2e3f4a5b", "name": "x", "severity": "Low", "query": "T | take 1",
        "queryFrequency": "PT1H", "queryPeriod": "PT1H", "triggerOperator": "lt", "triggerThreshold": 5,
        "tactics": ["Impact"], "relevantTechniques": ["T1498"],
        "entityMappings": [{"entityType": "IP", "fieldMappings": [{"identifier": "Address", "columnName": "Ip"}]}],
        "customDetails": {"A": "B"}, "alertDetailsOverride": {"alertDisplayNameFormat": "{{Ip}}"},
    }
    props = y2a.rule_to_properties(rule)
    assert props["triggerOperator"] == "LessThan"
    assert props["customDetails"] == {"A": "B"}
    assert props["alertDetailsOverride"]["alertDisplayNameFormat"] == "{{Ip}}"
    assert props["incidentConfiguration"]["groupingConfiguration"]["enabled"] is False
    assert props["entityMappings"][0]["fieldMappings"][0]["columnName"] == "Ip"


def test_hunting_queries_are_rejected_as_alert_rules() -> None:
    with pytest.raises(ValueError):
        y2a.rule_to_properties({"kind": "hunting"})


def test_committed_generated_files_are_current(repo_root: Path, rules_dir: Path, hunting_dir: Path) -> None:
    rules = y2a.load_rules(rules_dir)
    committed = json.loads((repo_root / "deploy" / "generated" / "rules-array.json").read_text())
    assert committed == y2a.build_bicep_array(rules), "run `make convert` and commit deploy/generated"
    committed_h = json.loads((repo_root / "deploy" / "generated" / "hunting-array.json").read_text())
    assert committed_h == y2a.build_hunting_array(y2a.load_hunting(hunting_dir))
