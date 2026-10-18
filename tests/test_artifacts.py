"""Static checks on the non-Python artefacts: workbook, playbooks, workflow, Bicep inputs."""

from __future__ import annotations

import json
from pathlib import Path

import yaml

from tools import kql_lint as kl


def test_workbook_is_valid_and_has_kql_tiles(repo_root: Path) -> None:
    wb = json.loads((repo_root / "workbooks" / "soc-overview.workbook.json").read_text())
    assert wb["version"] == "Notebook/1.0"
    kql_items = [i for i in wb["items"] if i["type"] == 3]
    titles = {i["content"]["title"] for i in kql_items}
    for expected in ("Incidents by severity", "MTTA / MTTR", "Top alerted entities",
                     "Authentication failures trend"):
        assert expected in titles
    assert any("ATT&CK tactic coverage" in t for t in titles)
    for item in kql_items:
        q = item["content"]["query"]
        cleaned, unterminated = kl.strip_strings_and_comments(q)
        assert not unterminated, item["content"]["title"]
        assert kl.check_balanced(cleaned) is None, item["content"]["title"]
        assert item["content"]["timeContextFromParameter"] == "TimeRange"


def test_playbooks_are_arm_templates_with_sentinel_trigger(repo_root: Path) -> None:
    playbooks = sorted((repo_root / "playbooks").glob("*/azuredeploy.json"))
    assert len(playbooks) == 3
    for path in playbooks:
        tpl = json.loads(path.read_text())
        assert tpl["$schema"].startswith("https://schema.management.azure.com/")
        workflow = next(r for r in tpl["resources"] if r["type"] == "Microsoft.Logic/workflows")
        assert workflow["identity"]["type"] == "SystemAssigned"
        definition = workflow["properties"]["definition"]
        assert "Microsoft_Sentinel_incident" in definition["triggers"]
        assert definition["triggers"]["Microsoft_Sentinel_incident"]["inputs"]["path"] == "/incident-creation"
        assert any(a.get("inputs", {}).get("path") == "/Incidents/Comment" for a in definition["actions"].values())
        assert (path.parent / "README.md").exists()
        readme = (path.parent / "README.md").read_text()
        assert "## Permissions required" in readme and "## Trigger" in readme


def test_workflow_has_validate_and_gated_deploy(repo_root: Path) -> None:
    wf = yaml.safe_load((repo_root / ".github" / "workflows" / "validate-and-deploy.yml").read_text())
    jobs = wf["jobs"]
    assert "validate" in jobs and "deploy" in jobs
    assert jobs["deploy"]["needs"] == "validate"
    assert jobs["deploy"]["environment"] == "sentinel-prod"
    assert "refs/heads/main" in jobs["deploy"]["if"]
    steps = " ".join(json.dumps(s) for s in jobs["validate"]["steps"])
    assert "validate_rules.py" in steps and "kql_lint.py" in steps and "pytest" in steps
    deploy_steps = " ".join(json.dumps(s) for s in jobs["deploy"]["steps"])
    assert "azure/login@" in deploy_steps and "az deployment group create" in deploy_steps


def test_bicep_modules_reference_generated_arrays(repo_root: Path) -> None:
    rules_bicep = (repo_root / "deploy" / "modules" / "analytics-rules.bicep").read_text()
    assert "loadJsonContent('../generated/rules-array.json')" in rules_bicep
    assert "Microsoft.SecurityInsights/alertRules" in rules_bicep
    main_bicep = (repo_root / "deploy" / "main.bicep").read_text()
    for module in ("workspace", "dcr", "connectors", "analytics-rules", "hunting-queries"):
        assert f"modules/{module}.bicep" in main_bicep
    generated = json.loads((repo_root / "deploy" / "generated" / "rules-array.json").read_text())
    assert all({"ruleId", "kind", "properties"} <= set(e) for e in generated)


def test_no_real_or_personal_data_in_samples(samples_dir: Path) -> None:
    text = (samples_dir / "SigninLogs.json").read_text() + (samples_dir / "SecurityEvent.json").read_text()
    assert "@example.com" in text
    assert "password" not in text.lower().replace("wrong password", "").replace("invalid username or password", "").replace("incorrect user id or password", "")
