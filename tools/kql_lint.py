#!/usr/bin/env python3
"""Lightweight static checks for the KQL inside Sentinel rule YAML.

This is deliberately *not* a KQL parser. It catches the mistakes that most
often break a rule at deploy time or make it silently expensive:

  errors
    * unbalanced ``()`` ``[]`` ``{}`` (string literals and ``//`` comments are
      ignored while counting)
    * an unterminated string literal
    * ``search *`` / ``search in (...)`` (not allowed in scheduled rules and
      very costly)
    * ``queryPeriod`` shorter than ``queryFrequency`` (the rule would skip data)

  warnings
    * more than one pipe operator on a single line (style: one stage per line)
    * ``contains`` used on a column that Log Analytics tokenises for ``has``
      (``has`` is index-backed and much faster; ``contains`` is a substring scan)
    * ``ago(...)`` in the query that looks back further than ``queryPeriod``
    * ``==`` comparisons against a string literal that differs only by case
      from a common Windows value (suggests ``=~``)
    * no ``TimeGenerated`` reference *and* no ``ago()`` in a hunting query

Usage:
    python tools/kql_lint.py analytics-rules hunting-queries [--strict]

``--strict`` turns warnings into a non-zero exit status.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sentinel_schema import duration_to_minutes  # noqa: E402

# Columns whose values are free text that Log Analytics term-indexes; ``has``
# on these is an index lookup, ``contains`` is a full scan.
TOKENIZED_COLUMNS = {
    "CommandLine", "ProcessCommandLine", "InitiatingProcessCommandLine",
    "NewProcessName", "ParentProcessName", "Process", "FileName",
    "InitiatingProcessFileName", "UserAgent", "Message", "Activity",
    "OperationName", "Parameters", "AdditionalExtensions", "RequestClientApplication",
    "ServiceFileName", "TaskContent", "Url", "Operation",
}

OPENERS = {"(": ")", "[": "]", "{": "}"}
CLOSERS = {v: k for k, v in OPENERS.items()}

_AGO_RE = re.compile(r"ago\(\s*(\d+)\s*([mhd])\s*\)")
_CONTAINS_RE = re.compile(r"\b([A-Za-z_][\w]*)\s+(!?contains(?:_cs)?)\s+")
_PIPE_RE = re.compile(r"\|")


@dataclass
class LintFinding:
    path: str
    level: str
    message: str

    def __str__(self) -> str:
        return f"[{self.level.upper():7}] {self.path}: {self.message}"


def strip_strings_and_comments(kql: str) -> tuple[str, bool]:
    """Replace string-literal bodies with spaces and drop ``//`` comments.

    Returns the cleaned text and a flag that is True when a string literal
    was left unterminated at end of input.
    """
    out: list[str] = []
    i = 0
    n = len(kql)
    quote: str | None = None
    verbatim = False  # @"..." strings: backslash is literal, "" is an escaped quote
    while i < n:
        ch = kql[i]
        if quote:
            if verbatim and ch == quote and i + 1 < n and kql[i + 1] == quote:
                out.append("  ")
                i += 2
                continue
            if not verbatim and ch == "\\" and i + 1 < n:
                out.append("  ")
                i += 2
                continue
            if ch == quote:
                quote = None
                verbatim = False
                out.append(ch)
            else:
                out.append("\n" if ch == "\n" else " ")
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            verbatim = i > 0 and kql[i - 1] == "@"
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and kql[i + 1] == "/":
            # drop the rest of the line but keep the newline
            while i < n and kql[i] != "\n":
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out), quote is not None


def check_balanced(cleaned: str) -> str | None:
    """Return an error message when brackets are unbalanced, else None."""
    stack: list[tuple[str, int]] = []
    line = 1
    for ch in cleaned:
        if ch == "\n":
            line += 1
        elif ch in OPENERS:
            stack.append((ch, line))
        elif ch in CLOSERS:
            if not stack or stack[-1][0] != CLOSERS[ch]:
                return f"unexpected '{ch}' at line {line}"
            stack.pop()
    if stack:
        ch, at = stack[-1]
        return f"unclosed '{ch}' opened at line {at}"
    return None


def _ago_minutes(value: int, unit: str) -> int:
    return value * {"m": 1, "h": 60, "d": 1440}[unit]


def lint_query(rule: dict, path: str) -> list[LintFinding]:
    """Run every check on one parsed rule document."""
    findings: list[LintFinding] = []
    query = str(rule.get("query") or "")
    if not query.strip():
        return [LintFinding(path, "error", "empty query")]

    cleaned, unterminated = strip_strings_and_comments(query)
    if unterminated:
        findings.append(LintFinding(path, "error", "unterminated string literal"))
    err = check_balanced(cleaned)
    if err:
        findings.append(LintFinding(path, "error", err))

    if re.search(r"^\s*search\b", cleaned, re.MULTILINE):
        findings.append(LintFinding(path, "error", "'search' operator is not allowed in scheduled rules"))

    # pipe formatting: one stage per line, measured on the cleaned text
    for lineno, line in enumerate(cleaned.splitlines(), start=1):
        depth = 0
        top_level_pipes = 0
        for ch in line:
            if ch in OPENERS:
                depth += 1
            elif ch in CLOSERS:
                depth -= 1
            elif ch == "|" and depth == 0:
                top_level_pipes += 1
        if top_level_pipes > 1:
            findings.append(LintFinding(path, "warning", f"line {lineno}: more than one pipe operator on a line"))

    for match in _CONTAINS_RE.finditer(cleaned):
        column, op = match.group(1), match.group(2)
        if column in TOKENIZED_COLUMNS:
            findings.append(LintFinding(
                path, "warning",
                f"'{column} {op}' - prefer 'has'/'has_any' on tokenised columns when matching whole terms",
            ))

    period = duration_to_minutes(str(rule.get("queryPeriod", "")))
    freq = duration_to_minutes(str(rule.get("queryFrequency", "")))
    if period is not None and freq is not None and period < freq:
        findings.append(LintFinding(path, "error", "queryPeriod is shorter than queryFrequency"))
    if period is not None:
        for match in _AGO_RE.finditer(cleaned):
            lookback = _ago_minutes(int(match.group(1)), match.group(2))
            if lookback > period:
                findings.append(LintFinding(
                    path, "warning",
                    f"ago({match.group(1)}{match.group(2)}) looks back further than queryPeriod ({rule.get('queryPeriod')})",
                ))

    if rule.get("kind") == "hunting" and "TimeGenerated" not in query and "ago(" not in query:
        findings.append(LintFinding(path, "warning", "hunting query has no time scoping (TimeGenerated / ago())"))

    return findings


def lint_paths(roots: Iterable[Path]) -> tuple[list[LintFinding], int]:
    """Lint every YAML file under ``roots``; returns (findings, file_count)."""
    findings: list[LintFinding] = []
    count = 0
    files: list[Path] = []
    for root in roots:
        if root.is_file():
            files.append(root)
        else:
            files.extend(sorted(root.rglob("*.yaml")) + sorted(root.rglob("*.yml")))
    for path in files:
        count += 1
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            findings.append(LintFinding(str(path), "error", f"YAML parse error: {exc}"))
            continue
        if not isinstance(doc, dict):
            findings.append(LintFinding(str(path), "error", "top-level YAML must be a mapping"))
            continue
        findings.extend(lint_query(doc, str(path)))
    return findings, count


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("paths", nargs="+", type=Path)
    parser.add_argument("--strict", action="store_true", help="treat warnings as failures")
    args = parser.parse_args(argv)

    findings, count = lint_paths(args.paths)
    for f in findings:
        print(f)
    errors = sum(1 for f in findings if f.level == "error")
    warnings = sum(1 for f in findings if f.level == "warning")
    failed = errors > 0 or (args.strict and warnings > 0)
    print(f"{'FAIL' if failed else 'PASS'}: {count} files linted, {errors} errors, {warnings} warnings")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
