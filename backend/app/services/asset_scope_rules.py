"""Asset block / allow rules (f6): which hosts may become assets.

Rules live in ``asset_scope_rules``. Organization rules (``session_id`` NULL)
apply to every ingest path; run rules apply only to the agent run they name.
They are evaluated before anything is written by:

* the agent's ``add_asset`` tool,
* scan output ingest (``scan_ingest.ensure_assets``),
* Android surface ingest and bbot / ScopeSentry imports (through
  ``import_scope.ImportScope``).

Decision: a matching **block** rule refuses the host. Then, when any enabled
**allow** rule applies (organization or run), the host must match one of
them. Rules only ever restrict: an allow rule never brings a host into scope
that the scope checks would refuse.

Kinds:

* ``domain_suffix``: ``example.com`` (also written ``*.example.com`` or
  ``.example.com``) matches the domain and every name below it;
* ``exact_host``: one host name or IP literal;
* ``cidr``: an IP literal inside the network (names are not resolved);
* ``regex``: an operator regex searched in the host name, compiled and run
  through ``safe_regex`` (bounded time).

Fail closed: if the rules cannot be read or compiled, :func:`load_rules`
raises :class:`AssetRulesUnavailable` and callers refuse the insert. A regex
that runs out of time counts as a match for a block rule and as no match for
an allow rule.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, List, Optional, Tuple

logger = logging.getLogger(__name__)

ACTIONS = ("block", "allow")
KINDS = ("domain_suffix", "exact_host", "cidr", "regex")
MAX_RULES_PER_ORG = 500
_LABEL = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")


class AssetRulesUnavailable(ValueError):
    """The rules could not be loaded; the insert must be refused."""


def normalize_host(value: str) -> str:
    from app.services.import_scope import normalize_host as _norm

    return _norm(value)


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _valid_hostname(name: str) -> bool:
    if not name or len(name) > 253:
        return False
    return all(_LABEL.match(label) for label in name.split("."))


def validate_rule(action: str, kind: str, pattern: str) -> str:
    """Normalised pattern, or ``ValueError`` with an operator-readable reason."""
    action = str(action or "").strip().lower()
    kind = str(kind or "").strip().lower()
    if action not in ACTIONS:
        raise ValueError(f"action must be one of {', '.join(ACTIONS)}")
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {', '.join(KINDS)}")
    text = str(pattern or "").strip()
    if not text or len(text) > 500 or any(ch in text for ch in "\r\n\0"):
        raise ValueError("pattern must be one line of 1 to 500 characters")
    if kind == "regex":
        from app.services.agent.safe_regex import compile_pattern

        compile_pattern(text, "regex pattern")
        return text
    text = text.lower().rstrip(".")
    if kind == "cidr":
        try:
            return str(ipaddress.ip_network(text, strict=False))
        except ValueError as exc:
            raise ValueError(f"not a CIDR network: {exc}") from exc
    if kind == "exact_host":
        if _is_ip(text):
            return str(ipaddress.ip_address(text))
        if not _valid_hostname(text):
            raise ValueError("exact_host must be a host name or an IP address")
        return text
    # domain_suffix
    if text.startswith("*."):
        text = text[2:]
    text = text.lstrip(".")
    if _is_ip(text) or not _valid_hostname(text) or "." not in text:
        raise ValueError("domain_suffix must be a domain such as example.com")
    return text


@dataclass
class _Compiled:
    id: Any
    action: str
    kind: str
    pattern: str
    session_id: Optional[str]
    regex: Any = None
    network: Any = None

    def label(self) -> str:
        scope = "run" if self.session_id else "organization"
        return f"{scope} {self.action} rule #{self.id} ({self.kind} {self.pattern})"

    def matches(self, host: str) -> bool:
        if self.kind == "exact_host":
            return host == self.pattern
        if self.kind == "domain_suffix":
            return host == self.pattern or host.endswith("." + self.pattern)
        if self.kind == "cidr":
            try:
                return ipaddress.ip_address(host) in self.network
            except (ValueError, TypeError):
                return False
        from app.services.agent.safe_regex import RegexTimeout, search

        try:
            return search(self.regex, host) is not None
        except RegexTimeout:
            # Fail closed: a block rule that cannot be decided blocks; an
            # allow rule that cannot be decided does not allow.
            return self.action == "block"


@dataclass
class RuleSet:
    rules: List[_Compiled] = field(default_factory=list)

    @property
    def has_allow(self) -> bool:
        return any(r.action == "allow" for r in self.rules)

    def evaluate(self, value: str) -> Tuple[bool, str, Any]:
        """``(allowed, reason, rule_id)`` for a host, host:port or URL."""
        host = normalize_host(value)
        if not host:
            return False, "no host", None
        for rule in self.rules:
            if rule.action == "block" and rule.matches(host):
                return False, f"blocked by {rule.label()}", rule.id
        allows = [r for r in self.rules if r.action == "allow"]
        if allows:
            for rule in allows:
                if rule.matches(host):
                    return True, f"allowed by {rule.label()}", rule.id
            return False, "not matched by any asset allow rule", None
        return True, "", None

    def allows(self, value: str) -> bool:
        return self.evaluate(value)[0]


def compile_rows(rows: Iterable[Any]) -> RuleSet:
    """Compile rule rows (or dicts). Raises ``AssetRulesUnavailable`` on a bad row."""
    out: List[_Compiled] = []
    for row in rows:
        get = (row.get if isinstance(row, dict) else lambda k, d=None, r=row: getattr(r, k, d))
        if not get("enabled", True):
            continue
        try:
            pattern = validate_rule(get("action"), get("kind"), get("pattern"))
        except ValueError as exc:
            raise AssetRulesUnavailable(
                f"asset rule #{get('id')} is invalid ({exc}); fix or delete it") from exc
        rule = _Compiled(id=get("id"), action=str(get("action")).lower(),
                         kind=str(get("kind")).lower(), pattern=pattern,
                         session_id=get("session_id"))
        if rule.kind == "regex":
            from app.services.agent.safe_regex import compile_pattern

            rule.regex = compile_pattern(pattern, "regex pattern")
        elif rule.kind == "cidr":
            rule.network = ipaddress.ip_network(pattern, strict=False)
        out.append(rule)
    return RuleSet(out)


def load_rules(db: Any, organization_id: int, session_id: Optional[str] = None) -> RuleSet:
    """Organization rules plus the rules of ``session_id``. Fail closed."""
    from app.models.asset_scope_rule import AssetScopeRule

    try:
        query = db.query(AssetScopeRule).filter(
            AssetScopeRule.organization_id == int(organization_id),
            AssetScopeRule.enabled.is_(True))
        if session_id:
            query = query.filter((AssetScopeRule.session_id.is_(None))
                                 | (AssetScopeRule.session_id == str(session_id)))
        else:
            query = query.filter(AssetScopeRule.session_id.is_(None))
        rows = query.order_by(AssetScopeRule.id).all()
    except Exception as exc:
        logger.warning("Asset rules of org %s could not be loaded (%s); refusing inserts",
                       organization_id, type(exc).__name__)
        raise AssetRulesUnavailable(
            "asset block/allow rules could not be loaded; nothing was inserted "
            "(retry, or check the database)") from exc
    return compile_rows(rows)


UNAVAILABLE_MESSAGE = ("Asset rules could not be loaded, so no asset was inserted "
                       "(fail closed). Retry later or ask an admin to check the asset rules.")


__all__ = [
    "ACTIONS", "KINDS", "AssetRulesUnavailable", "RuleSet", "compile_rows", "load_rules",
    "validate_rule", "UNAVAILABLE_MESSAGE",
]
