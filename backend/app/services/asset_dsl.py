"""Asset query language (parity P53).

A small, safe filter language for the asset list. A query is parsed into a
tree and compiled into SQLAlchemy expressions; every user value becomes a bound
parameter, and nothing is ever evaluated or pasted into SQL text.

Syntax
------

* ``field OP value``: a comparison. Values are bare words (``nginx``,
  ``*.example.com``, ``10.0.0.1``) or quoted strings (``"Log in"``,
  ``'it\\'s'``) with backslash escapes (``\\"``, ``\\'``, ``\\\\``, ``\\n``,
  ``\\t``).
* A bare value without a field searches the host name, value, address and
  page title.
* ``&&`` / ``AND`` and ``||`` / ``OR`` combine terms; AND binds tighter than
  OR. Two terms next to each other are joined by AND. Parentheses group.

Operators
---------

* ``=``: contains, case-insensitive (``title=login``).
* ``==``: equal, case-insensitive (``tech==nginx``).
* ``!=``: the negation of ``=`` for text, list and related fields (does not
  contain, and an empty field matches), and "not equal" for numbers.
* ``>``, ``>=``, ``<``, ``<=``: numeric fields only (port, status code, risk
  scores).

Only the fields in ``FIELDS`` are known. The query never chooses the
organization: the caller applies its tenant filter, and every condition here
is either on the asset row or a subquery correlated to it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field as dc_field
from typing import Any, Dict, List, Optional, Tuple, Union

MAX_LENGTH = 1000
MAX_DEPTH = 12
MAX_TERMS = 24
MAX_VALUE_LENGTH = 255

_OPERATORS = ("==", "!=", ">=", "<=", "=", ">", "<")
_SPECIAL = set("()=!<>&|\"'")
_ESCAPES = {"n": "\n", "t": "\t", "\\": "\\", '"': '"', "'": "'"}


class DSLError(ValueError):
    """A query that does not parse or compile. ``position`` is 0-based."""

    def __init__(self, message: str, position: int = 0):
        super().__init__(message)
        self.message = message
        self.position = max(0, int(position))

    def to_detail(self) -> Dict[str, Any]:
        return {"error": "invalid_dsl", "message": self.message, "position": self.position}

    def __str__(self) -> str:
        return f"{self.message} (at position {self.position})"


# ---------------------------------------------------------------------------
# Tokens
# ---------------------------------------------------------------------------


@dataclass
class Token:
    kind: str  # WORD | STRING | OP | AND | OR | LPAREN | RPAREN | EOF
    value: str
    pos: int


def tokenize(text: str) -> List[Token]:
    if len(text) > MAX_LENGTH:
        raise DSLError(f"query is longer than {MAX_LENGTH} characters", MAX_LENGTH)
    tokens: List[Token] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "(":
            tokens.append(Token("LPAREN", ch, i))
            i += 1
            continue
        if ch == ")":
            tokens.append(Token("RPAREN", ch, i))
            i += 1
            continue
        if text.startswith("&&", i):
            tokens.append(Token("AND", "&&", i))
            i += 2
            continue
        if text.startswith("||", i):
            tokens.append(Token("OR", "||", i))
            i += 2
            continue
        if ch in "&|":
            raise DSLError(f"use '{ch}{ch}' to combine terms", i)
        op = next((o for o in _OPERATORS if text.startswith(o, i)), None)
        if op:
            tokens.append(Token("OP", op, i))
            i += len(op)
            continue
        if ch == "!":
            raise DSLError("'!' must be followed by '=' (use !=)", i)
        if ch in "\"'":
            start, quote, i = i, ch, i + 1
            out: List[str] = []
            while True:
                if i >= n:
                    raise DSLError("unterminated quoted string", start)
                c = text[i]
                if c == "\\":
                    if i + 1 >= n:
                        raise DSLError("unterminated escape at end of query", i)
                    nxt = text[i + 1]
                    if nxt not in _ESCAPES:
                        raise DSLError(f"unknown escape '\\{nxt}'", i)
                    out.append(_ESCAPES[nxt])
                    i += 2
                    continue
                if c == quote:
                    i += 1
                    break
                out.append(c)
                i += 1
            tokens.append(Token("STRING", "".join(out), start))
            continue
        start = i
        while i < n and not text[i].isspace() and text[i] not in _SPECIAL:
            i += 1
        word = text[start:i]
        upper = word.upper()
        if upper == "AND":
            tokens.append(Token("AND", word, start))
        elif upper == "OR":
            tokens.append(Token("OR", word, start))
        else:
            tokens.append(Token("WORD", word, start))
    tokens.append(Token("EOF", "", n))
    return tokens


# ---------------------------------------------------------------------------
# Tree
# ---------------------------------------------------------------------------


@dataclass
class Term:
    field: str  # "" for a bare value (text search)
    op: str
    value: str
    pos: int


@dataclass
class Group:
    kind: str  # "and" | "or"
    children: List["Node"] = dc_field(default_factory=list)


Node = Union[Term, Group]


class _Parser:
    def __init__(self, tokens: List[Token]):
        self.tokens = tokens
        self.i = 0
        self.depth = 0
        self.terms = 0

    def peek(self) -> Token:
        return self.tokens[self.i]

    def take(self) -> Token:
        tok = self.tokens[self.i]
        self.i += 1
        return tok

    def parse(self) -> Node:
        if self.peek().kind == "EOF":
            raise DSLError("empty query", 0)
        node = self.or_expr()
        tok = self.peek()
        if tok.kind == "RPAREN":
            raise DSLError("unmatched ')'", tok.pos)
        if tok.kind != "EOF":
            raise DSLError(f"unexpected '{tok.value}'", tok.pos)
        return node

    def or_expr(self) -> Node:
        parts = [self.and_expr()]
        while self.peek().kind == "OR":
            self.take()
            parts.append(self.and_expr())
        return parts[0] if len(parts) == 1 else Group("or", parts)

    def and_expr(self) -> Node:
        parts = [self.atom()]
        while True:
            tok = self.peek()
            if tok.kind == "AND":
                self.take()
                parts.append(self.atom())
            elif tok.kind in ("WORD", "STRING", "LPAREN"):
                parts.append(self.atom())  # juxtaposition means AND
            else:
                break
        return parts[0] if len(parts) == 1 else Group("and", parts)

    def atom(self) -> Node:
        tok = self.peek()
        if tok.kind == "LPAREN":
            self.take()
            self.depth += 1
            if self.depth > MAX_DEPTH:
                raise DSLError(f"parentheses nested deeper than {MAX_DEPTH}", tok.pos)
            if self.peek().kind == "RPAREN":
                raise DSLError("empty parentheses", self.peek().pos)
            node = self.or_expr()
            close = self.peek()
            if close.kind != "RPAREN":
                raise DSLError("missing ')'", close.pos if close.kind != "EOF" else tok.pos)
            self.take()
            self.depth -= 1
            return node
        if tok.kind in ("WORD", "STRING"):
            self.take()
            self.terms += 1
            if self.terms > MAX_TERMS:
                raise DSLError(f"more than {MAX_TERMS} terms", tok.pos)
            nxt = self.peek()
            if nxt.kind == "OP":
                if tok.kind != "WORD":
                    raise DSLError("a field name cannot be quoted", tok.pos)
                self.take()
                value = self.peek()
                if value.kind not in ("WORD", "STRING"):
                    raise DSLError(f"expected a value after '{nxt.value}'", value.pos)
                self.take()
                return Term(tok.value.lower(), nxt.value, _value(value), tok.pos)
            return Term("", "=", _value(tok), tok.pos)
        if tok.kind == "OP":
            raise DSLError(f"expected a field before '{tok.value}'", tok.pos)
        if tok.kind in ("AND", "OR"):
            raise DSLError(f"expected a term before '{tok.value}'", tok.pos)
        if tok.kind == "RPAREN":
            raise DSLError("unmatched ')'", tok.pos)
        raise DSLError("unexpected end of query", tok.pos)


def _value(tok: Token) -> str:
    if len(tok.value) > MAX_VALUE_LENGTH:
        raise DSLError(f"value longer than {MAX_VALUE_LENGTH} characters", tok.pos)
    if "\x00" in tok.value:
        raise DSLError("NUL characters are not allowed", tok.pos)
    return tok.value


def parse(text: str) -> Node:
    """Parse ``text`` into a tree, checking syntax, limits and field names."""
    tree = _Parser(tokenize(str(text or ""))).parse()
    _check_fields(tree)
    return tree


# ---------------------------------------------------------------------------
# Fields
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FieldSpec:
    kind: str  # text | number | bool | enum | json_list | related
    help: str
    columns: Tuple[str, ...] = ()
    builder: Optional[str] = None  # related builder name


FIELDS: Dict[str, FieldSpec] = {
    "host": FieldSpec("text", "host name or asset value", ("value", "name")),
    "domain": FieldSpec("text", "asset value (domain, IP, URL)", ("value",)),
    "value": FieldSpec("text", "asset value", ("value",)),
    "name": FieldSpec("text", "asset name", ("name",)),
    "root_domain": FieldSpec("text", "registered root domain", ("root_domain",)),
    "url": FieldSpec("text", "URL that answered the live probe", ("live_url",)),
    "title": FieldSpec("text", "HTTP page title", ("http_title",)),
    "os": FieldSpec("text", "detected operating system", ("operating_system",)),
    "country": FieldSpec("text", "country name or code", ("country", "country_code")),
    "asn": FieldSpec("text", "autonomous system", ("asn",)),
    "isp": FieldSpec("text", "ISP", ("isp",)),
    "hosting": FieldSpec("text", "hosting provider or type", ("hosting_provider", "hosting_type")),
    "source": FieldSpec("text", "discovery source", ("discovery_source",)),
    "criticality": FieldSpec("text", "low, medium, high or critical", ("criticality",)),
    "ip": FieldSpec("related", "resolved address (primary or any current)", builder="ip"),
    "status_code": FieldSpec("number", "HTTP status of the live probe", ("http_status",)),
    "risk": FieldSpec("number", "risk score 0-100", ("risk_score",)),
    "ars": FieldSpec("number", "asset risk score 0-100", ("ars_score",)),
    "acs": FieldSpec("number", "asset criticality score 0-10", ("acs_score",)),
    "port": FieldSpec("related", "open port number", builder="port"),
    "service": FieldSpec("related", "service or product on an open port", builder="service"),
    "technology": FieldSpec("related", "detected technology", builder="technology"),
    "tag": FieldSpec("related", "tag or label", builder="tag"),
    "type": FieldSpec("enum", "asset type (domain, subdomain, ip_address, url ...)", ("asset_type",)),
    "status": FieldSpec("enum", "asset status (discovered, verified ...)", ("status",)),
    "live": FieldSpec("bool", "true or false", ("is_live",)),
    "in_scope": FieldSpec("bool", "true or false", ("in_scope",)),
    "owned": FieldSpec("bool", "true or false", ("is_owned",)),
    "public": FieldSpec("bool", "true or false", ("is_public",)),
    "login": FieldSpec("bool", "has a detected login portal", ("has_login_portal",)),
}

ALIASES = {
    "hostname": "host", "tech": "technology", "technologies": "technology",
    "tags": "tag", "label": "tag", "labels": "tag", "http_status": "status_code",
    "code": "status_code", "risk_score": "risk", "page_title": "title",
    "ip_address": "ip", "asset_type": "type", "ports": "port", "service_name": "service",
    "is_live": "live", "scope": "in_scope", "is_owned": "owned",
}

NUMERIC_OPS = {"==", "!=", ">", ">=", "<", "<="}
TEXT_OPS = {"=", "==", "!="}


def resolve_field(name: str) -> Optional[str]:
    name = name.lower()
    name = ALIASES.get(name, name)
    return name if name in FIELDS else None


def _check_fields(node: Node) -> None:
    if isinstance(node, Group):
        for child in node.children:
            _check_fields(child)
        return
    if not node.field:
        if not node.value.strip():
            raise DSLError("empty search value", node.pos)
        return
    name = resolve_field(node.field)
    if name is None:
        raise DSLError(f"unknown field '{node.field}' (known: {', '.join(sorted(FIELDS))})", node.pos)
    spec = FIELDS[name]
    numeric = spec.kind == "number" or name == "port"
    allowed = (NUMERIC_OPS | {"="}) if numeric else TEXT_OPS
    if node.op not in allowed:
        raise DSLError(f"field '{node.field}' does not support '{node.op}'", node.pos)
    if numeric:
        _int(node)
    if spec.kind == "bool":
        _bool(node)
    node.field = name


def _int(term: Term) -> int:
    try:
        value = int(term.value.strip(), 10)
    except ValueError:
        raise DSLError(f"'{term.field}' needs a whole number, got '{term.value}'", term.pos) from None
    if abs(value) > 2_147_483_647:
        raise DSLError(f"number out of range for '{term.field}'", term.pos)
    return value


def _bool(term: Term) -> bool:
    text = term.value.strip().lower()
    if text in ("true", "yes", "1"):
        return True
    if text in ("false", "no", "0"):
        return False
    raise DSLError(f"'{term.field}' needs true or false, got '{term.value}'", term.pos)


# ---------------------------------------------------------------------------
# Compile
# ---------------------------------------------------------------------------


def _like_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _contains(column, value: str):
    return column.ilike(f"%{_like_escape(value)}%", escape="\\")


def _iequal(column, value: str):
    from sqlalchemy import func

    return func.lower(column) == value.lower()


def _text_match(column, op: str, value: str):
    """``=`` contains, ``==`` equal; NULL never matches."""
    return _contains(column, value) if op == "=" else _iequal(column, value)


def _json_list_match(column, op: str, value: str):
    """Match one element of a JSON list of strings stored in ``column``.

    The list is compared as its JSON text (portable across PostgreSQL json
    and SQLite): ``==`` looks for the quoted element, ``=`` for the text
    inside any element.
    """
    from sqlalchemy import String, cast

    text = cast(column, String)
    encoded = json.dumps(value)[1:-1]  # the element as it is written in JSON
    if op == "==":
        return text.ilike(f'%"{_like_escape(encoded)}"%', escape="\\")
    return text.ilike(f"%{_like_escape(encoded)}%", escape="\\")


def _numeric(column, op: str, value: int):
    if op in ("=", "=="):
        return column == value
    if op == ">":
        return column > value
    if op == ">=":
        return column >= value
    if op == "<":
        return column < value
    return column <= value


def _enum_values(enum_cls, op: str, value: str) -> list:
    needle = value.strip().lower()
    if op == "==":
        return [m for m in enum_cls if m.value.lower() == needle or m.name.lower() == needle]
    return [m for m in enum_cls if needle in m.value.lower() or needle in m.name.lower()]


def _related(name: str, op: str, value: str, term: Term):
    """Positive condition (before ``!=`` negation) for a related field."""
    from sqlalchemy import exists, or_, select

    from app.models.asset import Asset
    from app.models.label import Label, asset_labels
    from app.models.port_service import PortService, PortState
    from app.models.technology import Technology, asset_technologies

    if name == "port":
        number = _int(term)
        cond = _numeric(PortService.port, "==" if op == "!=" else op, number)
        return exists(select(PortService.id).where(
            PortService.asset_id == Asset.id, PortService.state == PortState.OPEN, cond))
    if name == "service":
        cond = or_(_text_match(PortService.service_name, op, value),
                   _text_match(PortService.service_product, op, value))
        return exists(select(PortService.id).where(
            PortService.asset_id == Asset.id, PortService.state == PortState.OPEN, cond))
    if name == "technology":
        cond = or_(_text_match(Technology.name, op, value), _text_match(Technology.slug, op, value))
        return exists(select(asset_technologies.c.asset_id)
                      .join(Technology, Technology.id == asset_technologies.c.technology_id)
                      .where(asset_technologies.c.asset_id == Asset.id, cond))
    if name == "tag":
        label = exists(select(asset_labels.c.asset_id)
                       .join(Label, Label.id == asset_labels.c.label_id)
                       .where(asset_labels.c.asset_id == Asset.id,
                              Label.organization_id == Asset.organization_id,
                              _text_match(Label.name, op, value)))
        return or_(_json_list_match(Asset.tags, op, value), label)
    if name == "ip":
        return or_(_text_match(Asset.ip_address, op, value),
                   _json_list_match(Asset.ip_addresses, op, value))
    raise DSLError(f"unsupported field '{name}'", term.pos)  # pragma: no cover


def _term(term: Term):
    from sqlalchemy import and_, false, not_, or_, true

    from app.models.asset import Asset, AssetStatus, AssetType

    negate = term.op == "!="
    positive_op = "=" if negate else term.op
    if not term.field:
        cols = (Asset.name, Asset.value, Asset.ip_address, Asset.http_title)
        return or_(*[_contains(col, term.value) for col in cols])
    spec = FIELDS[term.field]
    if spec.kind == "number":
        column = getattr(Asset, spec.columns[0])
        number = _int(term)
        if negate:
            return or_(column.is_(None), column != number)
        return _numeric(column, term.op, number)
    if spec.kind == "bool":
        column = getattr(Asset, spec.columns[0])
        wanted = _bool(term)
        if negate:
            wanted = not wanted
        return column.is_(True) if wanted else or_(column.is_(False), column.is_(None))
    if spec.kind == "enum":
        column = getattr(Asset, spec.columns[0])
        enum_cls = AssetType if term.field == "type" else AssetStatus
        members = _enum_values(enum_cls, positive_op, term.value)
        positive = column.in_(members) if members else false()
        if negate:
            return or_(column.is_(None), not_(column.in_(members))) if members else true()
        return positive
    if spec.kind == "text":
        columns = [getattr(Asset, c) for c in spec.columns]
        if negate:
            # Does not contain: an empty field does not contain the value.
            return and_(*[or_(c.is_(None), not_(_contains(c, term.value))) for c in columns])
        return or_(*[_text_match(c, term.op, term.value) for c in columns])
    positive = _related(term.field, positive_op, term.value, term)
    return not_(positive) if negate else positive


def _compile(node: Node):
    from sqlalchemy import and_, or_

    if isinstance(node, Term):
        return _term(node)
    parts = [_compile(child) for child in node.children]
    return and_(*parts) if node.kind == "and" else or_(*parts)


def compile_filter(text: str):
    """SQLAlchemy boolean expression for ``text``; raises ``DSLError``."""
    return _compile(parse(text))


def validate(text: str) -> None:
    """Raise ``DSLError`` when ``text`` is not a valid query (no SQL built)."""
    parse(text)


def describe() -> Dict[str, Any]:
    """Fields, aliases and operators, for help text."""
    return {
        "fields": {name: {"kind": spec.kind, "help": spec.help} for name, spec in FIELDS.items()},
        "aliases": dict(ALIASES),
        "operators": {"=": "contains", "==": "equals", "!=": "does not contain / not equal",
                      ">": "greater", ">=": "at least", "<": "less", "<=": "at most"},
        "limits": {"max_length": MAX_LENGTH, "max_depth": MAX_DEPTH, "max_terms": MAX_TERMS},
    }


__all__ = ["DSLError", "FIELDS", "compile_filter", "describe", "parse", "tokenize", "validate"]
