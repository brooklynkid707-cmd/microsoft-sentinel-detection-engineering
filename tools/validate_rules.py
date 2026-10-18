#!/usr/bin/env python3
"""Validate Microsoft Sentinel analytics-rule and hunting-query YAML files.

Checks performed per file:
  * YAML parses to a mapping and every required field is present
  * ``id`` is a RFC 4122 UUID and unique across the whole rule set
  * ``severity`` / ``triggerOperator`` / ``kind`` are valid enum values
  * ``queryFrequency`` / ``queryPeriod`` are ISO 8601 durations within
    Sentinel limits (>= 5 min frequency, <= 14 day period)
  * ``tactics`` use the Sentinel enum spelling; ``relevantTechniques`` look
    like ``T1110`` or ``T1110.001``
  * ``query`` is a non-empty string
  * each entity mapping uses a known entity type, known identifiers, and
    every ``columnName`` is referenced somewhere in the query text
  * ``version`` is semantic (``1.0.0``)
  * duplicate rule *names* are reported as warnings

Usage:
    python tools/validate_rules.py analytics-rules hunting-queries
    python tools/validate_rules.py --json analytics-rules

Exit status is 1 when any error is found so CI fails fast.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sentinel_schema import (  # noqa: E402
    ENTITY_IDENTIFIERS,
    KNOWN_CONNECTORS,
    MAX_ENTITY_MAPPINGS,
    MAX_IDENTIFIERS_PER_ENTITY,
    MAX_PERIOD_MINUTES,
    MIN_FREQUENCY_MINUTES,
    REQUIRED_HUNTING_FIELDS,
    REQUIRED_SCHEDULED_FIELDS,
    RULE_KINDS,
    SEVERITIES,
    TACTICS,
    TECHNIQUE_RE,
    TRIGGER_OPERATORS,
    UUID_RE,
    VERSION_RE,
    duration_to_minutes,
)


@dataclass
class Finding:
    """A single validation problem."""

    path: str
    level: str  # "error" | "warning"
    message: str

    def __str__(self) -> str:
        return f"[{self.level.upper():7}] {self.path}: {self.message}"


@dataclass
class Report:
    """Aggregated validation results."""

    findings: list[Finding] = field(default_factory=list)
    files_checked: int = 0

    @property
    def errors(self) -> list[Finding]:
        return [f for f in self.findings if f.level == "error"]

    @property
    def warnings(self) -> list[Finding]:
        return [f for f in self.findings if f.level == "warning"]

    @property
    def ok(self) -> bool:
        return not self.errors

    def to_dict(self) -> dict[str, Any]:
        return {
            "files_checked": self.files_checked,
            "errors": len(self.errors),
            "warnings": len(self.warnings),
            "findings": [f.__dict__ for f in self.findings],
        }


def load_yaml(path: Path) -> Any:
    """Load a YAML document, raising on parse errors."""
    with path.open("r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def iter_rule_files(roots: Iterable[Path]) -> list[Path]:
    """Return every ``*.yaml`` / ``*.yml`` file under the given directories."""
    files: list[Path] = []
    for root in roots:
        if root.is_file():
            files.append(root)
            continue
        files.extend(sorted(root.rglob("*.yaml")))
        files.extend(sorted(root.rglob("*.yml")))
    return files


def _column_in_query(column: str, query: str) -> bool:
    """Return True if ``column`` appears as a token in the KQL text."""
    return re.search(rf"(?<![\w.]){re.escape(column)}(?![\w])", query) is not None


def validate_entity_mappings(rule: dict[str, Any], path: str, out: list[Finding]) -> None:
    """Validate the ``entityMappings`` block against Sentinel limits."""
    mappings = rule.get("entityMappings")
    query = str(rule.get("query") or "")
    if not isinstance(mappings, list) or not mappings:
        out.append(Finding(path, "error", "entityMappings must be a non-empty list"))
        return
    if len(mappings) > MAX_ENTITY_MAPPINGS:
        out.append(Finding(path, "error", f"more than {MAX_ENTITY_MAPPINGS} entity mappings"))
    for idx, mapping in enumerate(mappings):
        label = f"entityMappings[{idx}]"
        if not isinstance(mapping, dict):
            out.append(Finding(path, "error", f"{label} must be a mapping"))
            continue
        etype = mapping.get("entityType")
        if etype not in ENTITY_IDENTIFIERS:
            out.append(Finding(path, "error", f"{label}: unknown entityType {etype!r}"))
            continue
        fields = mapping.get("fieldMappings")
        if not isinstance(fields, list) or not fields:
            out.append(Finding(path, "error", f"{label}: fieldMappings must be a non-empty list"))
            continue
        if len(fields) > MAX_IDENTIFIERS_PER_ENTITY:
            out.append(Finding(path, "error", f"{label}: more than {MAX_IDENTIFIERS_PER_ENTITY} identifiers"))
        for fm in fields:
            ident = fm.get("identifier") if isinstance(fm, dict) else None
            column = fm.get("columnName") if isinstance(fm, dict) else None
            if ident not in ENTITY_IDENTIFIERS[etype]:
                out.append(Finding(path, "error", f"{label}: identifier {ident!r} not valid for {etype}"))
            if not column:
                out.append(Finding(path, "error", f"{label}: missing columnName"))
            elif not _column_in_query(str(column), query):
                out.append(Finding(path, "error", f"{label}: columnName {column!r} not found in query"))


def validate_rule(rule: Any, path: str) -> list[Finding]:
    """Validate a single parsed rule document and return its findings."""
    out: list[Finding] = []
    if not isinstance(rule, dict):
        return [Finding(path, "error", "top-level YAML must be a mapping")]

    kind = rule.get("kind")
    is_hunting = kind == "hunting"
    required = REQUIRED_HUNTING_FIELDS if is_hunting else REQUIRED_SCHEDULED_FIELDS
    for key in required:
        if key not in rule or rule[key] in (None, ""):
            out.append(Finding(path, "error", f"missing required field '{key}'"))

    if not is_hunting and kind not in RULE_KINDS:
        out.append(Finding(path, "error", f"kind must be one of {sorted(RULE_KINDS)} or 'hunting', got {kind!r}"))

    rid = str(rule.get("id", ""))
    if not UUID_RE.match(rid):
        out.append(Finding(path, "error", f"id {rid!r} is not a valid RFC 4122 UUID"))

    if not is_hunting:
        if rule.get("severity") not in SEVERITIES:
            out.append(Finding(path, "error", f"severity must be one of {sorted(SEVERITIES)}"))
        if rule.get("triggerOperator") not in TRIGGER_OPERATORS:
            out.append(Finding(path, "error", f"triggerOperator must be one of {sorted(TRIGGER_OPERATORS)}"))
        threshold = rule.get("triggerThreshold")
        if not isinstance(threshold, int) or isinstance(threshold, bool) or threshold < 0:
            out.append(Finding(path, "error", "triggerThreshold must be a non-negative integer"))
        freq = duration_to_minutes(str(rule.get("queryFrequency", "")))
        period = duration_to_minutes(str(rule.get("queryPeriod", "")))
        if freq is None:
            out.append(Finding(path, "error", "queryFrequency is not an ISO 8601 duration (e.g. PT1H)"))
        elif freq < MIN_FREQUENCY_MINUTES:
            out.append(Finding(path, "error", "queryFrequency must be at least PT5M"))
        if period is None:
            out.append(Finding(path, "error", "queryPeriod is not an ISO 8601 duration (e.g. P1D)"))
        elif period > MAX_PERIOD_MINUTES:
            out.append(Finding(path, "error", "queryPeriod may not exceed P14D"))
        if freq is not None and period is not None and period < freq:
            out.append(Finding(path, "error", "queryPeriod must be >= queryFrequency"))

    tactics = rule.get("tactics")
    if not isinstance(tactics, list) or not tactics:
        out.append(Finding(path, "error", "tactics must be a non-empty list"))
    else:
        for t in tactics:
            if t not in TACTICS:
                out.append(Finding(path, "error", f"unknown tactic {t!r} (use Sentinel spelling, e.g. CredentialAccess)"))

    techniques = rule.get("relevantTechniques")
    if not isinstance(techniques, list) or not techniques:
        out.append(Finding(path, "error", "relevantTechniques must be a non-empty list"))
    else:
        for t in techniques:
            if not TECHNIQUE_RE.match(str(t)):
                out.append(Finding(path, "error", f"technique {t!r} does not look like T1234 or T1234.001"))

    query = rule.get("query")
    if not isinstance(query, str) or not query.strip():
        out.append(Finding(path, "error", "query must be a non-empty string"))

    connectors = rule.get("requiredDataConnectors")
    if not isinstance(connectors, list) or not connectors:
        out.append(Finding(path, "error", "requiredDataConnectors must be a non-empty list"))
    else:
        for c in connectors:
            if not isinstance(c, dict) or "connectorId" not in c or "dataTypes" not in c:
                out.append(Finding(path, "error", "each requiredDataConnectors entry needs connectorId and dataTypes"))
            elif c["connectorId"] not in KNOWN_CONNECTORS:
                out.append(Finding(path, "warning", f"connectorId {c['connectorId']!r} is not in the known list"))

    if not VERSION_RE.match(str(rule.get("version", ""))):
        out.append(Finding(path, "error", "version must be semantic, e.g. 1.0.0"))

    if "entityMappings" in rule:
        validate_entity_mappings(rule, path, out)

    name = str(rule.get("name", ""))
    if len(name) > 256:
        out.append(Finding(path, "error", "name exceeds 256 characters"))
    if len(str(rule.get("description", ""))) > 5000:
        out.append(Finding(path, "error", "description exceeds 5000 characters"))

    return out


def validate_paths(roots: Iterable[Path]) -> Report:
    """Validate every YAML rule under ``roots`` and detect duplicate ids."""
    report = Report()
    seen_ids: dict[str, str] = {}
    seen_names: dict[str, str] = {}
    for path in iter_rule_files(roots):
        report.files_checked += 1
        label = str(path)
        try:
            doc = load_yaml(path)
        except yaml.YAMLError as exc:
            report.findings.append(Finding(label, "error", f"YAML parse error: {exc}"))
            continue
        report.findings.extend(validate_rule(doc, label))
        if isinstance(doc, dict):
            rid = str(doc.get("id", ""))
            if rid in seen_ids:
                report.findings.append(Finding(label, "error", f"duplicate id {rid} (also in {seen_ids[rid]})"))
            else:
                seen_ids[rid] = label
            name = str(doc.get("name", ""))
            if name and name in seen_names:
                report.findings.append(Finding(label, "warning", f"duplicate name {name!r} (also in {seen_names[name]})"))
            else:
                seen_names[name] = label
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("paths", nargs="+", type=Path, help="rule directories or files")
    parser.add_argument("--json", action="store_true", help="emit a JSON report instead of text")
    args = parser.parse_args(argv)

    report = validate_paths(args.paths)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        for finding in report.findings:
            print(finding)
        status = "PASS" if report.ok else "FAIL"
        print(
            f"{status}: {report.files_checked} files checked, "
            f"{len(report.errors)} errors, {len(report.warnings)} warnings"
        )
    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
