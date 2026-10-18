"""Simulator tests: the KQL subset finds the planted hits and refuses what it cannot run."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from tools import simulate as sim


@pytest.fixture(scope="module")
def results(samples_dir: Path, rules_dir: Path) -> dict[str, sim.SimResult]:
    return {r.rule_file: r for r in sim.simulate_dir(rules_dir, samples_dir)}


def test_samples_exist_and_are_synthetic(samples_dir: Path) -> None:
    sec = json.loads((samples_dir / "SecurityEvent.json").read_text())
    sig = json.loads((samples_dir / "SigninLogs.json").read_text())
    assert len(sec) > 100 and len(sig) > 50
    ips = {r.get("IpAddress") for r in sec} | {r.get("IPAddress") for r in sig}
    for ip in ips:
        if ip and ip not in ("-",):
            assert ip.startswith(("10.", "203.0.113.", "198.51.100.", "192.0.2.")), ip


def test_brute_force_rule_finds_planted_ip(results: dict[str, sim.SimResult]) -> None:
    r = results["sec-4625-brute-force.yaml"]
    assert r.supported and r.would_fire
    assert len(r.rows) == 1
    assert r.rows[0]["IpAddress"] == "203.0.113.45"
    assert r.rows[0]["FailedAttempts"] == 30
    assert r.rows[0]["DistinctAccounts"] == 5


def test_password_spray_rule_finds_planted_ip(results: dict[str, sim.SimResult]) -> None:
    r = results["signin-password-spray-by-ip.yaml"]
    assert r.would_fire
    assert r.rows[0]["IPAddress"] == "198.51.100.77"
    assert r.rows[0]["DistinctUsers"] == 15


def test_ntlm_spray_rule(results: dict[str, sim.SimResult]) -> None:
    r = results["sec-4776-ntlm-password-spray.yaml"]
    assert r.would_fire and r.rows[0]["Workstation"] == "KALI-BOX"
    assert r.rows[0]["AttemptsPerAccount"] == 1.0


def test_single_event_rules_fire_once(results: dict[str, sim.SimResult]) -> None:
    expectations = {
        "sec-1102-security-log-cleared.yaml": ("SubjectUserName", "adm-mallory"),
        "sec-4720-local-account-created.yaml": ("TargetUserName", "svc_backup2"),
        "sec-4719-audit-policy-changed.yaml": ("SubjectUserName", "adm-mallory"),
        "sec-4728-4732-privileged-group-add.yaml": ("MemberAccount", "svc_backup2"),
        "sec-4698-scheduled-task-created.yaml": ("TaskCommand", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"),
        "signin-legacy-authentication.yaml": ("ClientAppUsed", "IMAP4"),
        "signin-high-risk-successful.yaml": ("RiskLevelDuringSignIn", "high"),
    }
    for rule_file, (column, expected) in expectations.items():
        r = results[rule_file]
        assert r.supported, f"{rule_file}: {r.reason}"
        assert r.would_fire and len(r.rows) == 1, rule_file
        assert r.rows[0][column] == expected, rule_file


def test_encoded_powershell_excludes_benign_and_sccm(results: dict[str, sim.SimResult]) -> None:
    r = results["sec-4688-encoded-powershell.yaml"]
    assert r.would_fire and len(r.rows) == 1
    assert r.rows[0]["SubjectUserName"] == "bsmith"
    assert "-enc" in r.rows[0]["CommandLine"]


def test_mfa_fatigue_counts_denials(results: dict[str, sim.SimResult]) -> None:
    r = results["signin-mfa-fatigue.yaml"]
    assert r.would_fire
    row = r.rows[0]
    assert row["UserPrincipalName"] == "ljones@example.com"
    assert row["MfaPrompts"] == 12 and row["Denied"] == 8 and row["Timeouts"] == 4
    assert row["SourceIP"] == "203.0.113.99"


def test_explicit_credential_fanout(results: dict[str, sim.SimResult]) -> None:
    r = results["sec-4648-explicit-credentials-lateral.yaml"]
    assert r.would_fire and r.rows[0]["DistinctTargets"] == 6


def test_unsupported_rules_are_reported_not_faked(results: dict[str, sim.SimResult]) -> None:
    joins = results["sec-4624-success-after-failures.yaml"]
    assert not joins.supported and "join" in joins.reason
    travel = results["signin-impossible-travel.yaml"]
    assert not travel.supported and "serialize" in travel.reason
    assert all(not r.would_fire for r in results.values() if not r.supported)


def test_evaluator_primitives() -> None:
    ctx = sim.Context(now=datetime(2026, 1, 1, tzinfo=timezone.utc))
    rows = [
        {"TimeGenerated": "2025-12-31T23:30:00Z", "User": "a", "Cmd": "powershell -enc AAAA", "N": 3},
        {"TimeGenerated": "2025-12-31T20:00:00Z", "User": "b", "Cmd": "notepad.exe", "N": 5},
        {"TimeGenerated": "2025-12-31T23:45:00Z", "User": "a", "Cmd": "cmd /c whoami", "N": 1},
    ]
    q = """
    let Suspicious = dynamic(["enc", "whoami"]);
    T
    | where TimeGenerated > ago(1h)
    | where Cmd has_any (Suspicious)
    | summarize Hits = count(), Total = sum(N), Cmds = make_set(Cmd) by User
    | where Hits >= 2
    """
    out = sim.run_pipeline(q, {"T": rows}, ctx)
    assert out == [{"User": "a", "Hits": 2, "Total": 4.0, "Cmds": ["powershell -enc AAAA", "cmd /c whoami"]}]
    assert sim._has("powershell.exe -w hidden", "-w hidden")
    assert not sim._has("hiddenfolder", "hidden")
    with pytest.raises(sim.Unsupported):
        sim.run_pipeline("T | join kind=inner (T) on User", {"T": rows}, ctx)
