#!/usr/bin/env python3
"""Run a *small subset* of the analytics rules against synthetic sample data.

This is **not** a KQL engine. It implements just enough of the language to
execute the simpler rules in this repository against ``samples/*.json`` so
that a reviewer can see the detection logic fire on planted events without an
Azure subscription. Anything outside the subset is reported as
``unsupported`` with the reason, never silently approximated.

Supported subset
----------------
Pipeline operators
    ``where``, ``summarize ... by ...``, ``project``, ``project-away``,
    ``project-rename``, ``project-reorder``, ``extend``, ``take`` / ``limit``,
    ``sort by`` / ``order by`` (asc/desc on a single column), and scalar
    ``let Name = <literal | timespan | dynamic([...])>;`` statements
Aggregations
    ``count()``, ``dcount(col)``, ``countif(expr)``, ``make_set(col[, n])``,
    ``min(col)``, ``max(col)``, ``sum(col)``, ``bin(TimeGenerated, 1h)`` in
    the ``by`` clause
Scalar operators / functions
    ``== != =~ !~ > >= < <=``, ``and or not``, ``in``, ``!in``, ``in~``,
    ``has``, ``!has``, ``has_any``, ``has_all``, ``contains``, ``!contains``,
    ``startswith``, ``endswith``, ``matches regex``,
    ``ago()``, ``now()``, ``datetime()``, ``tolower()``, ``toupper()``,
    ``tostring()``, ``toint()``, ``toreal()``/``todouble()``, ``round()``,
    ``strlen()``, ``isempty()``, ``isnotempty()``, ``strcat()``, ``split()``
    (two-arg form), ``iff()``, ``case()``, ``coalesce()``, ``extract()``,
    ``x[i]`` indexing, ``Dynamic.property`` access on JSON columns,
    arithmetic ``+ - * /``

Everything else (``join``, ``parse``, ``mv-expand``, ``let``, ``union``,
``geo_distance_2points``, ``series_*``, ``arg_max`` ...) is out of scope.

Clock
-----
``now()`` is defined as the newest ``TimeGenerated`` in the loaded sample
tables plus one minute, so ``ago(1h)`` style filters behave as they would
have at the moment the data was generated.

Usage:
    python tools/simulate.py --samples samples --rules analytics-rules
    python tools/simulate.py --samples samples --rules analytics-rules --only sec-4625
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

import yaml

Row = dict[str, Any]


class Unsupported(Exception):
    """Raised when a query uses something outside the supported subset."""


# --------------------------------------------------------------------------- #
# Tokeniser
# --------------------------------------------------------------------------- #

_TOKEN_RE = re.compile(
    r"""
    (?P<ws>\s+)
  | (?P<comment>//[^\n]*)
  | (?P<rawstr>@"(?:[^"]|"")*"|@'(?:[^']|'')*')
  | (?P<str>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')
  | (?P<timespan>\d+(?:\.\d+)?[dhms]\b)
  | (?P<num>\d+(?:\.\d+)?)
  | (?P<op>==|!=|=~|!~|>=|<=|!in~|!in|in~|!has_any|!has|!contains|!startswith|!endswith|[-+*/<>=(),|\[\].;])
  | (?P<ident>[A-Za-z_][A-Za-z0-9_]*)
    """,
    re.VERBOSE,
)


@dataclass
class Token:
    kind: str
    value: str

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"{self.kind}:{self.value}"


def tokenize(text: str) -> list[Token]:
    """Split KQL text into tokens, dropping whitespace and comments."""
    tokens: list[Token] = []
    pos = 0
    while pos < len(text):
        m = _TOKEN_RE.match(text, pos)
        if not m:
            raise Unsupported(f"cannot tokenise near: {text[pos:pos + 20]!r}")
        pos = m.end()
        kind = m.lastgroup or ""
        if kind in ("ws", "comment"):
            continue
        tokens.append(Token(kind, m.group()))
    return tokens


# --------------------------------------------------------------------------- #
# Expression AST + evaluator
# --------------------------------------------------------------------------- #

Expr = Callable[[Row, "Context"], Any]


@dataclass
class Context:
    now: datetime
    lets: dict[str, Any] = field(default_factory=dict)


def _parse_timespan(text: str) -> timedelta:
    value, unit = float(text[:-1]), text[-1]
    return timedelta(**{{"d": "days", "h": "hours", "m": "minutes", "s": "seconds"}[unit]: value})


def _parse_datetime(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value
    if not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _terms(text: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", str(text).lower())


def _has(haystack: Any, needle: Any) -> bool:
    """KQL ``has``: needle terms must appear as a contiguous run of whole terms."""
    hay = _terms(haystack)
    need = _terms(needle)
    if not need:
        return False
    n = len(need)
    return any(hay[i:i + n] == need for i in range(len(hay) - n + 1))


def _coerce_pair(a: Any, b: Any) -> tuple[Any, Any]:
    """Make two values comparable (datetime strings, numeric strings)."""
    da, db = _parse_datetime(a), _parse_datetime(b)
    if isinstance(a, datetime) or isinstance(b, datetime):
        return da, db
    if isinstance(a, (int, float)) and isinstance(b, str):
        try:
            return a, float(b)
        except ValueError:
            return str(a), b
    if isinstance(b, (int, float)) and isinstance(a, str):
        try:
            return float(a), b
        except ValueError:
            return a, str(b)
    return a, b


class ExprParser:
    """Recursive-descent parser producing closures over a row."""

    def __init__(self, tokens: list[Token]):
        self.tokens = tokens
        self.i = 0

    # -- helpers -----------------------------------------------------------
    def peek(self, offset: int = 0) -> Token | None:
        idx = self.i + offset
        return self.tokens[idx] if idx < len(self.tokens) else None

    def next(self) -> Token:
        tok = self.peek()
        if tok is None:
            raise Unsupported("unexpected end of expression")
        self.i += 1
        return tok

    def accept(self, value: str, kind: str | None = None) -> bool:
        tok = self.peek()
        if tok and tok.value.lower() == value.lower() and (kind is None or tok.kind == kind):
            self.i += 1
            return True
        return False

    def expect(self, value: str) -> None:
        if not self.accept(value):
            tok = self.peek()
            raise Unsupported(f"expected {value!r} but found {tok.value if tok else 'EOF'!r}")

    def at_end(self) -> bool:
        return self.i >= len(self.tokens)

    # -- grammar -----------------------------------------------------------
    def parse(self) -> Expr:
        expr = self.parse_or()
        if not self.at_end():
            raise Unsupported(f"unexpected token {self.peek().value!r}")  # type: ignore[union-attr]
        return expr

    def parse_or(self) -> Expr:
        left = self.parse_and()
        while self.accept("or", "ident"):
            right = self.parse_and()
            left = (lambda l, r: lambda row, ctx: bool(l(row, ctx)) or bool(r(row, ctx)))(left, right)
        return left

    def parse_and(self) -> Expr:
        left = self.parse_not()
        while self.accept("and", "ident"):
            right = self.parse_not()
            left = (lambda l, r: lambda row, ctx: bool(l(row, ctx)) and bool(r(row, ctx)))(left, right)
        return left

    def parse_not(self) -> Expr:
        if self.accept("not", "ident"):
            self.expect("(")
            inner = self.parse_or()
            self.expect(")")
            return lambda row, ctx: not inner(row, ctx)
        return self.parse_comparison()

    def parse_comparison(self) -> Expr:
        left = self.parse_additive()
        tok = self.peek()
        if tok is None:
            return left
        op = tok.value.lower()
        if tok.kind == "ident" and op == "matches":
            self.next()
            self.expect("regex")
            pattern_expr = self.parse_additive()
            return lambda row, ctx: re.search(_regex(str(pattern_expr(row, ctx))), str(left(row, ctx) or "")) is not None
        string_ops = {
            "has", "!has", "has_any", "!has_any", "has_all", "contains", "!contains",
            "startswith", "!startswith", "endswith", "!endswith", "in", "!in", "in~", "!in~",
            "contains_cs", "has_cs", "startswith_cs", "endswith_cs",
        }
        if op in string_ops:
            self.next()
            if op.endswith("in") or op.endswith("in~") or op.endswith("has_any") or op == "has_all":
                self.expect("(")
                items: list[Expr] = []
                while not self.accept(")"):
                    items.append(self.parse_or())
                    self.accept(",")
                return _list_op(op, left, items)
            right = self.parse_additive()
            return _string_op(op, left, right)
        if tok.kind == "op" and op in ("==", "!=", "=~", "!~", ">", ">=", "<", "<="):
            self.next()
            right = self.parse_additive()
            return _compare(op, left, right)
        return left

    def parse_additive(self) -> Expr:
        left = self.parse_term()
        while True:
            tok = self.peek()
            if tok and tok.kind == "op" and tok.value in ("+", "-"):
                self.next()
                right = self.parse_term()
                left = _arith(tok.value, left, right)
            else:
                return left

    def parse_term(self) -> Expr:
        left = self.parse_unary()
        while True:
            tok = self.peek()
            if tok and tok.kind == "op" and tok.value in ("*", "/"):
                self.next()
                right = self.parse_unary()
                left = _arith(tok.value, left, right)
            else:
                return left

    def parse_unary(self) -> Expr:
        if self.accept("-", "op"):
            inner = self.parse_postfix()
            return lambda row, ctx: -inner(row, ctx)
        return self.parse_postfix()

    def parse_postfix(self) -> Expr:
        expr = self.parse_primary()
        while True:
            if self.accept("[", "op"):
                index = self.parse_or()
                self.expect("]")
                expr = (lambda e, idx: lambda row, ctx: _index(e(row, ctx), idx(row, ctx)))(expr, index)
            elif self.accept(".", "op"):
                key = self.next()
                if key.kind != "ident":
                    raise Unsupported("expected property name after '.'")
                expr = (lambda e, k: lambda row, ctx: _prop(e(row, ctx), k))(expr, key.value)
            else:
                return expr

    def parse_primary(self) -> Expr:
        tok = self.next()
        if tok.kind == "num":
            value: Any = float(tok.value) if "." in tok.value else int(tok.value)
            return lambda row, ctx: value
        if tok.kind == "timespan":
            span = _parse_timespan(tok.value)
            return lambda row, ctx: span
        if tok.kind == "str":
            text = _unquote(tok.value)
            return lambda row, ctx: text
        if tok.kind == "rawstr":
            raw = tok.value[2:-1]
            return lambda row, ctx: raw
        if tok.kind == "op" and tok.value == "(":
            inner = self.parse_or()
            self.expect(")")
            return inner
        if tok.kind == "op" and tok.value == "[":
            items: list[Expr] = []
            while not self.accept("]"):
                items.append(self.parse_or())
                self.accept(",")
            return lambda row, ctx: [it(row, ctx) for it in items]
        if tok.kind == "ident":
            name = tok.value
            if self.accept("(", "op"):
                args: list[Expr] = []
                while not self.accept(")"):
                    args.append(self.parse_or())
                    self.accept(",")
                return _function(name, args)
            if name.lower() == "true":
                return lambda row, ctx: True
            if name.lower() == "false":
                return lambda row, ctx: False
            return lambda row, ctx: row[name] if name in row else ctx.lets.get(name)
        raise Unsupported(f"unexpected token {tok.value!r}")


def _unquote(literal: str) -> str:
    body = literal[1:-1]
    return bytes(body, "utf-8").decode("unicode_escape")


def _regex(pattern: str) -> str:
    # RE2 and Python agree on the patterns used in this repository.
    return pattern


def _index(value: Any, idx: Any) -> Any:
    if isinstance(value, list):
        try:
            return value[int(idx)]
        except (IndexError, ValueError):
            return None
    if isinstance(value, dict):
        return value.get(str(idx))
    return None


def _prop(value: Any, key: str) -> Any:
    """Dynamic property access (``Status.additionalDetails``)."""
    if isinstance(value, str) and value[:1] in "{[":
        try:
            value = json.loads(value)
        except ValueError:
            return None
    if isinstance(value, dict):
        return value.get(key)
    return None


def _arith(op: str, left: Expr, right: Expr) -> Expr:
    def run(row: Row, ctx: Context) -> Any:
        a, b = left(row, ctx), right(row, ctx)
        if op == "+":
            return a + b
        if op == "-":
            return a - b
        if op == "*":
            return a * b
        return a / b if b else None
    return run


def _compare(op: str, left: Expr, right: Expr) -> Expr:
    def run(row: Row, ctx: Context) -> bool:
        a, b = _coerce_pair(left(row, ctx), right(row, ctx))
        if op == "==":
            return a == b
        if op == "!=":
            return a != b
        if op == "=~":
            return str(a).lower() == str(b).lower()
        if op == "!~":
            return str(a).lower() != str(b).lower()
        if a is None or b is None:
            return False
        if op == ">":
            return a > b
        if op == ">=":
            return a >= b
        if op == "<":
            return a < b
        return a <= b
    return run


def _string_op(op: str, left: Expr, right: Expr) -> Expr:
    negate = op.startswith("!")
    base = op.lstrip("!").removesuffix("_cs")
    case_sensitive = op.endswith("_cs")

    def run(row: Row, ctx: Context) -> bool:
        a, b = str(left(row, ctx) or ""), str(right(row, ctx) or "")
        if base == "has":
            result = _has(a, b)
        else:
            if not case_sensitive:
                a, b = a.lower(), b.lower()
            if base == "contains":
                result = b in a
            elif base == "startswith":
                result = a.startswith(b)
            else:
                result = a.endswith(b)
        return not result if negate else result
    return run


def _list_op(op: str, left: Expr, items: list[Expr]) -> Expr:
    negate = op.startswith("!")
    base = op.lstrip("!")

    def run(row: Row, ctx: Context) -> bool:
        value = left(row, ctx)
        candidates = []
        for it in items:
            v = it(row, ctx)
            candidates.extend(v) if isinstance(v, list) else candidates.append(v)
        if base == "in":
            result = any(_coerce_pair(value, c)[0] == _coerce_pair(value, c)[1] for c in candidates)
        elif base == "in~":
            result = str(value).lower() in {str(c).lower() for c in candidates}
        elif base == "has_any":
            result = any(_has(value, c) for c in candidates)
        else:  # has_all
            result = all(_has(value, c) for c in candidates)
        return not result if negate else result
    return run


def _function(name: str, args: list[Expr]) -> Expr:
    lname = name.lower()
    if lname == "ago":
        return lambda row, ctx: ctx.now - args[0](row, ctx)
    if lname == "now":
        return lambda row, ctx: ctx.now
    if lname == "datetime":
        return lambda row, ctx: _parse_datetime(args[0](row, ctx))
    if lname == "tolower":
        return lambda row, ctx: str(args[0](row, ctx) or "").lower()
    if lname == "toupper":
        return lambda row, ctx: str(args[0](row, ctx) or "").upper()
    if lname == "tostring":
        return lambda row, ctx: "" if args[0](row, ctx) is None else str(args[0](row, ctx))
    if lname in ("toint", "tolong", "todouble"):
        def to_num(row: Row, ctx: Context) -> Any:
            try:
                return float(args[0](row, ctx)) if lname == "todouble" else int(float(args[0](row, ctx)))
            except (TypeError, ValueError):
                return None
        return to_num
    if lname in ("toreal", "todouble"):
        def to_real(row: Row, ctx: Context) -> Any:
            try:
                return float(args[0](row, ctx))
            except (TypeError, ValueError):
                return None
        return to_real
    if lname == "round":
        def round_fn(row: Row, ctx: Context) -> Any:
            value = args[0](row, ctx)
            digits = int(args[1](row, ctx)) if len(args) > 1 else 0
            return None if value is None else round(float(value), digits)
        return round_fn
    if lname == "iff" or lname == "iif":
        return lambda row, ctx: args[1](row, ctx) if args[0](row, ctx) else args[2](row, ctx)
    if lname == "coalesce":
        def coalesce_fn(row: Row, ctx: Context) -> Any:
            for a in args:
                v = a(row, ctx)
                if v not in (None, ""):
                    return v
            return None
        return coalesce_fn
    if lname == "case":
        if len(args) < 3 or len(args) % 2 == 0:
            raise Unsupported("case() needs predicate/value pairs plus a default")

        def case_fn(row: Row, ctx: Context) -> Any:
            for i in range(0, len(args) - 1, 2):
                if args[i](row, ctx):
                    return args[i + 1](row, ctx)
            return args[-1](row, ctx)
        return case_fn
    if lname == "extract":
        def extract_fn(row: Row, ctx: Context) -> Any:
            pattern = str(args[0](row, ctx))
            group = int(args[1](row, ctx))
            text = str(args[2](row, ctx) or "")
            m = re.search(pattern, text)
            return m.group(group) if m else None
        return extract_fn
    if lname == "dynamic":
        return args[0]
    if lname == "strlen":
        return lambda row, ctx: len(str(args[0](row, ctx) or ""))
    if lname == "isempty":
        return lambda row, ctx: args[0](row, ctx) in (None, "")
    if lname == "isnotempty":
        return lambda row, ctx: args[0](row, ctx) not in (None, "")
    if lname == "strcat":
        return lambda row, ctx: "".join(str(a(row, ctx) or "") for a in args)
    if lname == "split":
        return lambda row, ctx: str(args[0](row, ctx) or "").split(str(args[1](row, ctx)))
    if lname == "bin":
        def bin_fn(row: Row, ctx: Context) -> Any:
            value = _parse_datetime(args[0](row, ctx))
            span = args[1](row, ctx)
            if value is None or not isinstance(span, timedelta):
                return None
            epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
            delta = value - epoch
            return epoch + timedelta(seconds=(delta.total_seconds() // span.total_seconds()) * span.total_seconds())
        return bin_fn
    raise Unsupported(f"scalar function {name}() is not supported")


# --------------------------------------------------------------------------- #
# Pipeline
# --------------------------------------------------------------------------- #

UNSUPPORTED_OPERATORS = (
    "join", "union", "mv-expand", "mv-apply", "parse", "serialize", "prev", "next",
    "arg_max", "arg_min", "make-series", "evaluate", "lookup", "externaldata", "invoke",
)


def split_pipeline(tokens: list[Token]) -> list[list[Token]]:
    """Split tokens on top-level ``|``."""
    stages: list[list[Token]] = [[]]
    depth = 0
    for tok in tokens:
        if tok.kind == "op" and tok.value in "([":
            depth += 1
        elif tok.kind == "op" and tok.value in ")]":
            depth -= 1
        if tok.kind == "op" and tok.value == "|" and depth == 0:
            stages.append([])
        else:
            stages[-1].append(tok)
    return stages


def _split_top_level(tokens: list[Token], sep: str = ",") -> list[list[Token]]:
    parts: list[list[Token]] = [[]]
    depth = 0
    for tok in tokens:
        if tok.kind == "op" and tok.value in "([":
            depth += 1
        elif tok.kind == "op" and tok.value in ")]":
            depth -= 1
        if tok.kind == "op" and tok.value == sep and depth == 0:
            parts.append([])
        else:
            parts[-1].append(tok)
    return [p for p in parts if p]


def _named_expr(tokens: list[Token]) -> tuple[str | None, list[Token]]:
    """``Name = expr`` -> (Name, expr tokens); otherwise (None, tokens)."""
    if len(tokens) >= 3 and tokens[0].kind == "ident" and tokens[1].kind == "op" and tokens[1].value == "=":
        return tokens[0].value, tokens[2:]
    return None, tokens


def _default_name(tokens: list[Token]) -> str:
    if tokens and tokens[0].kind == "ident":
        if len(tokens) > 1 and tokens[1].value == "(":
            inner = [t.value for t in tokens[2:-1]]
            return f"{tokens[0].value}_{'_'.join(inner)}".rstrip("_") if inner else f"{tokens[0].value}_"
        return tokens[0].value
    return "expr"


class Aggregator:
    """One aggregation column of a ``summarize``."""

    def __init__(self, name: str, tokens: list[Token]):
        self.name = name
        if not tokens or tokens[0].kind != "ident" or len(tokens) < 3 or tokens[1].value != "(":
            raise Unsupported(f"unsupported aggregation {' '.join(t.value for t in tokens)!r}")
        self.func = tokens[0].value.lower()
        inner = tokens[2:-1]
        self.args = [ExprParser(part).parse() for part in _split_top_level(inner)]
        if self.func not in ("count", "dcount", "countif", "make_set", "min", "max", "sum"):
            raise Unsupported(f"aggregation {self.func}() is not supported")

    def compute(self, rows: list[Row], ctx: Context) -> Any:
        if self.func == "count":
            return len(rows)
        values = [self.args[0](r, ctx) for r in rows] if self.args else []
        if self.func == "dcount":
            return len({v for v in values if v is not None})
        if self.func == "countif":
            return sum(1 for v in values if v)
        if self.func == "make_set":
            limit = int(self.args[1](rows[0], ctx)) if len(self.args) > 1 and rows else 1048576
            seen: list[Any] = []
            for v in values:
                if v is not None and v not in seen:
                    seen.append(v)
            return seen[:limit]
        if self.func == "sum":
            return sum(float(v) for v in values if v is not None)
        comparable = [v for v in values if v is not None]
        if not comparable:
            return None
        parsed = [_parse_datetime(v) or v for v in comparable]
        return min(parsed) if self.func == "min" else max(parsed)


def run_pipeline(query: str, tables: dict[str, list[Row]], ctx: Context) -> list[Row]:
    """Execute ``query`` against the in-memory ``tables``."""
    for keyword in UNSUPPORTED_OPERATORS:
        if re.search(rf"(?<![\w-]){re.escape(keyword)}(?![\w-])", query):
            raise Unsupported(f"operator '{keyword}' is not supported")
    statements = _split_top_level(tokenize(query), ";")
    if not statements:
        raise Unsupported("empty query")
    for stmt in statements[:-1]:
        _bind_let(stmt, ctx)
    stages = split_pipeline(statements[-1])
    head = stages[0]
    if head and head[0].kind == "ident" and head[0].value.lower() == "let":
        raise Unsupported("tabular let (let X = Table | ...) is not supported")
    if head and head[0].kind == "ident" and head[0].value.lower() == "union":
        raise Unsupported("'union' is not supported")
    if len(head) != 1 or head[0].kind != "ident":
        raise Unsupported("query must start with a bare table name")
    table = head[0].value
    if table not in tables:
        raise Unsupported(f"no sample data for table {table}")
    rows: list[Row] = [dict(r) for r in tables[table]]

    for stage in stages[1:]:
        if not stage:
            continue
        op = stage[0].value.lower()
        body = stage[1:]
        if op == "project" and len(body) >= 2 and body[0].value == "-" and body[1].kind == "ident":
            op = f"project-{body[1].value.lower()}"
            body = body[2:]
        if op == "where":
            pred = ExprParser(body).parse()
            rows = [r for r in rows if pred(r, ctx)]
        elif op == "extend":
            for part in _split_top_level(body):
                name, expr_tokens = _named_expr(part)
                if name is None:
                    raise Unsupported("extend requires Name = expr")
                expr = ExprParser(expr_tokens).parse()
                for r in rows:
                    r[name] = expr(r, ctx)
        elif op == "project":
            cols: list[tuple[str, Expr]] = []
            for part in _split_top_level(body):
                name, expr_tokens = _named_expr(part)
                expr = ExprParser(expr_tokens).parse()
                cols.append((name or _default_name(expr_tokens), expr))
            rows = [{name: expr(r, ctx) for name, expr in cols} for r in rows]
        elif op == "summarize":
            rows = _summarize(body, rows, ctx)
        elif op == "project-reorder":
            pass  # column order does not affect results
        elif op == "project-away":
            drop = {t.value for t in body if t.kind == "ident"}
            rows = [{k: v for k, v in r.items() if k not in drop} for r in rows]
        elif op == "project-rename":
            for part in _split_top_level(body):
                new_name, old_tokens = _named_expr(part)
                if new_name is None or len(old_tokens) != 1:
                    raise Unsupported("project-rename requires New = Old")
                old = old_tokens[0].value
                for r in rows:
                    if old in r:
                        r[new_name] = r.pop(old)
        elif op in ("take", "limit"):
            rows = rows[: int(body[0].value)]
        elif op in ("sort", "order"):
            if not body or body[0].value.lower() != "by":
                raise Unsupported("sort requires 'by'")
            col = body[1].value
            desc = not (len(body) > 2 and body[2].value.lower() == "asc")
            rows.sort(key=lambda r: (r.get(col) is None, r.get(col)), reverse=desc)
        else:
            raise Unsupported(f"operator '{op}' is not supported")
    return rows


def _bind_let(tokens: list[Token], ctx: Context) -> None:
    """Bind a scalar ``let Name = <literal | timespan | dynamic([...])>``."""
    if len(tokens) < 4 or tokens[0].value.lower() != "let" or tokens[2].value != "=":
        raise Unsupported("only scalar 'let Name = value;' statements are supported")
    name = tokens[1].value
    body = tokens[3:]
    if any(t.kind == "op" and t.value == "|" for t in body):
        raise Unsupported(f"tabular let '{name}' (let X = Table | ...) is not supported")
    expr = ExprParser(body).parse()
    ctx.lets[name] = expr({}, ctx)


def _summarize(body: list[Token], rows: list[Row], ctx: Context) -> list[Row]:
    by_index = next((i for i, t in enumerate(body) if t.kind == "ident" and t.value.lower() == "by"), None)
    agg_tokens = body if by_index is None else body[:by_index]
    by_tokens = [] if by_index is None else body[by_index + 1:]

    aggregators: list[Aggregator] = []
    for part in _split_top_level(agg_tokens):
        name, expr_tokens = _named_expr(part)
        aggregators.append(Aggregator(name or _default_name(expr_tokens), expr_tokens))

    keys: list[tuple[str, Expr]] = []
    for part in _split_top_level(by_tokens):
        name, expr_tokens = _named_expr(part)
        if name is None and expr_tokens[0].value.lower() == "bin":
            name = expr_tokens[2].value  # bin(TimeGenerated, 1h) keeps the column name
        keys.append((name or _default_name(expr_tokens), ExprParser(expr_tokens).parse()))

    groups: dict[tuple, list[Row]] = {}
    key_values: dict[tuple, dict[str, Any]] = {}
    for r in rows:
        kv = {name: expr(r, ctx) for name, expr in keys}
        gk = tuple(json.dumps(v, default=str, sort_keys=True) for v in kv.values())
        groups.setdefault(gk, []).append(r)
        key_values.setdefault(gk, kv)

    out: list[Row] = []
    for gk, members in groups.items():
        row = dict(key_values[gk])
        for agg in aggregators:
            row[agg.name] = agg.compute(members, ctx)
        out.append(row)
    return out


# --------------------------------------------------------------------------- #
# Rule runner
# --------------------------------------------------------------------------- #

@dataclass
class SimResult:
    rule_file: str
    rule_name: str
    supported: bool
    rows: list[Row]
    would_fire: bool
    reason: str = ""


def load_samples(samples_dir: Path) -> dict[str, list[Row]]:
    """Load ``<Table>.json`` files into a table name -> rows mapping."""
    tables: dict[str, list[Row]] = {}
    for path in sorted(samples_dir.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, list):
            tables[path.stem] = data
    return tables


def sample_clock(tables: dict[str, list[Row]]) -> datetime:
    """``now()`` = newest TimeGenerated across all tables + 1 minute."""
    newest: datetime | None = None
    for rows in tables.values():
        for r in rows:
            dt = _parse_datetime(r.get("TimeGenerated"))
            if dt and (newest is None or dt > newest):
                newest = dt
    return (newest or datetime.now(timezone.utc)) + timedelta(minutes=1)


def _fires(rule: dict[str, Any], rows: list[Row]) -> bool:
    op = rule.get("triggerOperator", "gt")
    threshold = int(rule.get("triggerThreshold", 0))
    n = len(rows)
    return {"gt": n > threshold, "lt": n < threshold, "eq": n == threshold, "ne": n != threshold}[op]


def simulate_rule(rule: dict[str, Any], rule_file: str, tables: dict[str, list[Row]], ctx: Context) -> SimResult:
    """Run one rule document; never raises for unsupported KQL."""
    name = str(rule.get("name", rule_file))
    try:
        rows = run_pipeline(str(rule["query"]), tables, ctx)
    except Unsupported as exc:
        return SimResult(rule_file, name, False, [], False, str(exc))
    return SimResult(rule_file, name, True, rows, _fires(rule, rows))


def simulate_dir(rules_dir: Path, samples_dir: Path, only: str | None = None) -> list[SimResult]:
    tables = load_samples(samples_dir)
    ctx = Context(now=sample_clock(tables))
    results: list[SimResult] = []
    for path in sorted(rules_dir.rglob("*.yaml")):
        if only and only not in path.name:
            continue
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(rule, dict) or rule.get("kind") == "hunting":
            continue
        results.append(simulate_rule(rule, path.name, tables, ctx))
    return results


def _fmt(value: Any) -> str:
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(value, list):
        return "[" + ", ".join(str(v) for v in value[:4]) + ("..." if len(value) > 4 else "") + "]"
    return str(value)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--samples", type=Path, default=Path("samples"))
    parser.add_argument("--rules", type=Path, default=Path("analytics-rules"))
    parser.add_argument("--only", help="substring filter on the rule file name")
    parser.add_argument("--show-rows", type=int, default=3, help="result rows to print per firing rule")
    args = parser.parse_args(argv)

    results = simulate_dir(args.rules, args.samples, args.only)
    supported = [r for r in results if r.supported]
    fired = [r for r in supported if r.would_fire]
    print(f"clock: now() = {sample_clock(load_samples(args.samples)).strftime('%Y-%m-%dT%H:%M:%SZ')} (newest sample + 1m)")
    print(f"rules evaluated: {len(results)}  supported by subset: {len(supported)}  would fire: {len(fired)}\n")
    for r in results:
        if not r.supported:
            print(f"  SKIP   {r.rule_file:<45} unsupported: {r.reason}")
            continue
        state = "FIRE" if r.would_fire else "quiet"
        print(f"  {state:<6} {r.rule_file:<45} {len(r.rows)} result row(s)")
        if r.would_fire:
            for row in r.rows[: args.show_rows]:
                print("         " + ", ".join(f"{k}={_fmt(v)}" for k, v in row.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
