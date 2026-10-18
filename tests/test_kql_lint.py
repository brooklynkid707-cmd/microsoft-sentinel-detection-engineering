"""Linter tests: shipped KQL is clean; bad fixture triggers every check."""

from __future__ import annotations

from pathlib import Path

import yaml

from tools import kql_lint as kl


def test_shipped_rules_have_no_lint_findings(rules_dir: Path, hunting_dir: Path) -> None:
    findings, count = kl.lint_paths([rules_dir, hunting_dir])
    assert count >= 30
    assert not findings, "\n".join(str(f) for f in findings)


def test_bad_kql_fixture_triggers_checks(fixtures_dir: Path) -> None:
    doc = yaml.safe_load((fixtures_dir / "bad" / "bad-kql.yaml").read_text())
    msgs = [f.message for f in kl.lint_query(doc, "bad-kql.yaml")]
    joined = "\n".join(msgs)
    assert "unclosed '('" in joined
    assert "'search' operator is not allowed" in joined
    assert "more than one pipe operator on a line" in joined
    assert "'CommandLine contains'" in joined
    assert "ago(7d) looks back further than queryPeriod" in joined


def test_strings_and_comments_are_ignored_when_balancing() -> None:
    cleaned, unterminated = kl.strip_strings_and_comments('T | where X == "a ( b" // comment ( \n| take 1')
    assert not unterminated
    assert kl.check_balanced(cleaned) is None
    assert "comment" not in cleaned


def test_verbatim_string_with_trailing_backslash() -> None:
    cleaned, unterminated = kl.strip_strings_and_comments('T | where P startswith @"\\Microsoft\\Windows\\"')
    assert not unterminated
    assert kl.check_balanced(cleaned) is None


def test_unterminated_string_detected() -> None:
    _, unterminated = kl.strip_strings_and_comments('T | where X == "oops')
    assert unterminated


def test_period_shorter_than_frequency_is_lint_error() -> None:
    doc = {"query": "T | take 1", "queryFrequency": "PT1H", "queryPeriod": "PT30M"}
    msgs = [f for f in kl.lint_query(doc, "x") if f.level == "error"]
    assert any("queryPeriod is shorter than queryFrequency" in f.message for f in msgs)


def test_strict_mode_fails_on_warnings(fixtures_dir: Path) -> None:
    assert kl.main([str(fixtures_dir / "bad" / "bad-kql.yaml")]) == 1
    doc_path = fixtures_dir / "dup" / "dup-a.yaml"
    assert kl.main([str(doc_path)]) == 0
    assert kl.main([str(doc_path), "--strict"]) == 0
