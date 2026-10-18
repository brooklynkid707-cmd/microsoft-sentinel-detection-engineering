"""Coverage generator tests: matrix and Navigator layer are produced from the rules."""

from __future__ import annotations

import json
from pathlib import Path

from tools import attack_coverage as ac


def test_coverage_matrix_contains_expected_techniques(rules_dir: Path, hunting_dir: Path) -> None:
    cov = ac.build_coverage(ac.load_rules([rules_dir, hunting_dir]))
    assert len(cov.rules) >= 30
    assert "T1110" in cov.matrix and cov.matrix["T1110"]["CredentialAccess"] >= 2
    assert "T1003.001" in cov.matrix
    assert "T1070.001" in cov.matrix and cov.matrix["T1070.001"]["DefenseEvasion"] >= 1
    assert "T1114.003" in cov.matrix
    assert len(cov.tactics_used) >= 10


def test_markdown_render_has_matrix_table(rules_dir: Path, hunting_dir: Path) -> None:
    cov = ac.build_coverage(ac.load_rules([rules_dir, hunting_dir]))
    md = ac.render_markdown(cov)
    assert md.startswith("# MITRE ATT&CK coverage")
    assert "## Technique x tactic matrix" in md
    assert "| T1110 | Brute Force |" in md
    assert "| Credential Access |" in md
    # each technique row ends with its total
    for line in md.splitlines():
        if line.startswith("| T1110 |"):
            assert line.rstrip("|").split("|")[-1].strip().isdigit()


def test_navigator_layer_shape(rules_dir: Path, hunting_dir: Path) -> None:
    cov = ac.build_coverage(ac.load_rules([rules_dir, hunting_dir]))
    layer = ac.render_navigator_layer(cov)
    assert layer["domain"] == "enterprise-attack"
    assert layer["versions"]["layer"] == "4.5"
    assert layer["techniques"], "layer must list techniques"
    entry = next(t for t in layer["techniques"] if t["techniqueID"] == "T1110" and t["tactic"] == "credential-access")
    assert entry["score"] >= 2
    assert "Brute force" in entry["comment"] or "spray" in entry["comment"].lower()
    assert layer["gradient"]["maxValue"] == max(t["score"] for t in layer["techniques"])


def test_cli_writes_both_files(tmp_path: Path, rules_dir: Path, hunting_dir: Path) -> None:
    md = tmp_path / "cov.md"
    nav = tmp_path / "layer.json"
    assert ac.main(["--rules", str(rules_dir), "--hunting", str(hunting_dir),
                    "--markdown", str(md), "--navigator", str(nav)]) == 0
    assert md.exists() and nav.exists()
    assert json.loads(nav.read_text())["name"]


def test_committed_coverage_doc_is_current(repo_root: Path, rules_dir: Path, hunting_dir: Path) -> None:
    cov = ac.build_coverage(ac.load_rules([rules_dir, hunting_dir]))
    committed = (repo_root / "docs" / "ATTACK-COVERAGE.md").read_text(encoding="utf-8")
    assert committed == ac.render_markdown(cov), "run `make coverage` and commit docs/ATTACK-COVERAGE.md"
