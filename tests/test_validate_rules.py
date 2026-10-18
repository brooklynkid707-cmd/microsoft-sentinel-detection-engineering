"""Validator tests: shipped rules pass, fixture rules fail for the right reasons."""

from __future__ import annotations

from pathlib import Path

import yaml

from tools import validate_rules as vr
from tools.sentinel_schema import duration_to_minutes


def _messages(findings: list[vr.Finding]) -> str:
    return "\n".join(f.message for f in findings)


def test_all_shipped_rules_pass_validation(rules_dir: Path, hunting_dir: Path) -> None:
    report = vr.validate_paths([rules_dir, hunting_dir])
    assert report.files_checked >= 30
    assert report.ok, "\n".join(str(f) for f in report.errors)


def test_shipped_rule_counts(rules_dir: Path, hunting_dir: Path) -> None:
    assert len(list(rules_dir.glob("*.yaml"))) >= 20
    assert len(list(hunting_dir.glob("*.yaml"))) >= 10


def test_missing_required_fields_are_reported(fixtures_dir: Path) -> None:
    doc = yaml.safe_load((fixtures_dir / "bad" / "bad-missing-fields.yaml").read_text())
    findings = vr.validate_rule(doc, "bad-missing-fields.yaml")
    msgs = _messages(findings)
    for key in ("query", "tactics", "relevantTechniques", "entityMappings"):
        assert f"missing required field '{key}'" in msgs


def test_uuid_and_enum_errors(fixtures_dir: Path) -> None:
    doc = yaml.safe_load((fixtures_dir / "bad" / "bad-uuid-and-enums.yaml").read_text())
    msgs = _messages(vr.validate_rule(doc, "x"))
    assert "not a valid RFC 4122 UUID" in msgs
    assert "severity must be one of" in msgs
    assert "triggerOperator must be one of" in msgs
    assert "triggerThreshold must be a non-negative integer" in msgs
    assert "unknown tactic 'Credential Access'" in msgs
    assert "technique 1110" in msgs and "technique 'T11'" in msgs
    assert "version must be semantic" in msgs


def test_entity_mapping_errors(fixtures_dir: Path) -> None:
    doc = yaml.safe_load((fixtures_dir / "bad" / "bad-entity-mapping.yaml").read_text())
    msgs = _messages(vr.validate_rule(doc, "x"))
    assert "unknown entityType 'Laptop'" in msgs
    assert "identifier 'Address' not valid for Account" in msgs
    assert "columnName 'DeviceName' not found in query" in msgs


def test_schedule_errors(fixtures_dir: Path) -> None:
    doc = yaml.safe_load((fixtures_dir / "bad" / "bad-schedule.yaml").read_text())
    msgs = _messages(vr.validate_rule(doc, "x"))
    assert "queryFrequency must be at least PT5M" in msgs
    assert "queryPeriod may not exceed P14D" in msgs


def test_period_shorter_than_frequency_is_an_error() -> None:
    doc = yaml.safe_load(Path(__file__).parent.joinpath("fixtures/dup/dup-a.yaml").read_text())
    doc["queryFrequency"] = "PT2H"
    doc["queryPeriod"] = "PT1H"
    msgs = _messages(vr.validate_rule(doc, "x"))
    assert "queryPeriod must be >= queryFrequency" in msgs


def test_duplicate_ids_detected(fixtures_dir: Path) -> None:
    report = vr.validate_paths([fixtures_dir / "dup"])
    assert report.files_checked == 2
    assert any("duplicate id" in f.message for f in report.errors)


def test_duration_parsing() -> None:
    assert duration_to_minutes("PT5M") == 5
    assert duration_to_minutes("PT1H") == 60
    assert duration_to_minutes("P1D") == 1440
    assert duration_to_minutes("P14D") == 14 * 1440
    assert duration_to_minutes("P1DT12H") == 36 * 60
    assert duration_to_minutes("1h") is None
    assert duration_to_minutes("") is None


def test_cli_exit_codes(fixtures_dir: Path, rules_dir: Path, capsys) -> None:
    assert vr.main([str(rules_dir)]) == 0
    assert vr.main([str(fixtures_dir / "bad")]) == 1
    out = capsys.readouterr().out
    assert "FAIL" in out and "PASS" in out


def test_every_rule_has_unique_name_and_id(rules_dir: Path, hunting_dir: Path) -> None:
    ids: set[str] = set()
    names: set[str] = set()
    for path in list(rules_dir.glob("*.yaml")) + list(hunting_dir.glob("*.yaml")):
        doc = yaml.safe_load(path.read_text())
        assert doc["id"] not in ids, f"duplicate id in {path}"
        assert doc["name"] not in names, f"duplicate name in {path}"
        ids.add(doc["id"])
        names.add(doc["name"])
