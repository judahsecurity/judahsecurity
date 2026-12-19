"""Passive signals: leads already sitting in this run's recorded traffic (q2, T75).

Every request the run made (backend tools and sandbox relay alike) is stored
as ``http_exchange`` evidence and indexed in ``traffic_index``. Many bugs show
in those responses before anyone probes for them: a parameter echoed into
HTML, a database or template error, a stack trace, a source map, CORS that
reflects any Origin with credentials, an unsigned JWT, a session cookie
without HttpOnly, an API key in a body. Until now those were seen only when
the model happened to ask for a matching probe. This module scans recorded
traffic deterministically and keeps the results as **leads**:

* **Never evidence.** A lead names the exchange it came from so a worker can
  read it, but the planner and workers are told to confirm with a fresh
  request; the finding gate still needs execution-owned proof.
* **Scoped.** One book per (organization, agent session), read only from that
  session's namespaced evidence store; books are dropped when the session is
  purged and never mixed (``_BOOKS`` is keyed by both ids and checks the
  store namespace too).
* **Bounded.** At most ``SCAN_LIMIT`` index rows are looked at per refresh
  and ``BATCH`` new exchanges are read (the rest wait for the next refresh),
  bodies are read up to 128 KB, at most ``MAX_LEADS`` leads are kept (the
  rest are counted), and the planner sees at most ``PAGE`` new leads per
  round plus a count of the remainder.
* **Deduped.** One lead per (kind, host, method, route template, parameter or
  name); repeats only raise its count.
* **Redacted and framed.** Details are short, pass ``redact_sensitive``, and
  the planner block is wrapped in the nonce-tagged untrusted-data envelope.
* **Shown once.** A page of leads is offered to one planning round; it is
  marked shown only when that round produced a plan, otherwise it is offered
  again.

Each lead carries a canonical coverage class (``coverage_classes``) so the
planner can seed hypotheses and cells under the same names Prowl's passes use.
Passive access gaps (``access_gaps.py``) join the same book.

Idea from ARTEX (traffic signals and the planner's passive-signal page);
independent implementation and detection lists.
"""

from __future__ import annotations

import hashlib
import logging
import re
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qsl, urlsplit

from app.services.agent import traffic_analyzers as ta

logger = logging.getLogger(__name__)

SCAN_LIMIT = 2000
BATCH = 400
MAX_LEADS = 200
MAX_SUMMARIES = 2000
PAGE = 10
MAX_BOOKS = 64
MAX_HYPOTHESES = 24
MAX_STATES = 2000
MAX_BLOCK_BYTES = 2400
SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}

HEADER = (
    "## Passive traffic leads\n"
    "Deterministic signals found in traffic this run already recorded (no requests were sent "
    "for them). A lead is NOT evidence: confirm it with a fresh request before submitting "
    "anything. Each line: id, severity, class, method, host+route, what was seen, source "
    "evidence id."
)

# --------------------------------------------------------------------------
# detection lists (Prowl's own)
# --------------------------------------------------------------------------

_SQL_ERRORS: Tuple[Tuple[str, "re.Pattern[str]"], ...] = (
    ("mysql", re.compile(r"You have an error in your SQL syntax|mysql_fetch_|"
                         r"MySqlException|Warning: mysqli?_|SQLSTATE\[(?:42000|HY000)\]", re.I)),
    ("postgresql", re.compile(r"PG::SyntaxError|psycopg2\.(?:errors|ProgrammingError)|"
                              r"unterminated quoted string at or near|"
                              r"syntax error at or near \"|pg_query\(\)", re.I)),
    ("mssql", re.compile(r"Unclosed quotation mark after the character string|"
                         r"Microsoft OLE DB Provider for SQL Server|\[SQL Server\]|"
                         r"System\.Data\.SqlClient\.SqlException", re.I)),
    ("oracle", re.compile(r"\bORA-0(?:0933|0936|1756|1789)\b|quoted string not properly terminated",
                          re.I)),
    ("sqlite", re.compile(r"sqlite3\.OperationalError|SQLITE_ERROR|"
                          r"unrecognized token: \"|near \"[^\"]{1,40}\": syntax error", re.I)),
    ("generic", re.compile(r"\bSQL syntax\b.{0,60}\berror\b|\bODBC\b.{0,40}\bDriver\b.{0,40}error|"
                           r"org\.hibernate\.(?:QueryException|exception)|"
                           r"SequelizeDatabaseError|knex: .{0,40}syntax", re.I)),
)
_TEMPLATE_ERRORS: Tuple[Tuple[str, "re.Pattern[str]"], ...] = (
    ("jinja2", re.compile(r"jinja2\.exceptions\.|TemplateSyntaxError", re.I)),
    ("twig", re.compile(r"Twig[_\\]Error", re.I)),
    ("freemarker", re.compile(r"freemarker\.(?:core|template)\.", re.I)),
    ("velocity", re.compile(r"org\.apache\.velocity\.", re.I)),
    ("thymeleaf", re.compile(r"org\.thymeleaf\.exceptions", re.I)),
    ("smarty", re.compile(r"Smarty(?:Compiler)?Exception|Smarty error:", re.I)),
    ("erb", re.compile(r"\(erb\):\d+:in|ActionView::Template::Error", re.I)),
    ("handlebars", re.compile(r"Parse error on line \d+:[\s\S]{0,80}Expecting", re.I)),
    ("mako", re.compile(r"mako\.exceptions\.", re.I)),
)
_STACK_TRACES: Tuple[Tuple[str, "re.Pattern[str]"], ...] = (
    ("python", re.compile(r"Traceback \(most recent call last\):")),
    ("java", re.compile(r"(?:Exception|Error)(?::[^\n]{0,200})?\n\s+at [a-zA-Z_$][\w$.]+\([\w$]+\.java:\d+\)")),
    ("dotnet", re.compile(r"System\.[A-Za-z.]+Exception[\s\S]{0,300}\n\s+at [\w.<>`]+\(")),
    ("php", re.compile(r"(?:Fatal error|Uncaught [A-Za-z\\]+Exception)[\s\S]{0,300} on line <b>?\d+|"
                       r"Stack trace:\s*\n?#0 ", re.I)),
    ("node", re.compile(r"\n\s+at (?:[\w.<>]+ )?\(?/[\w./-]+\.(?:js|ts|mjs):\d+:\d+\)?")),
    ("ruby", re.compile(r"\.rb:\d+:in `[^']{1,80}'")),
    ("go", re.compile(r"goroutine \d+ \[running\]:")),
)
_REFLECT_SKIP = frozenset({"true", "false", "null", "none", "undefined", "json", "html", "text",
                           "asc", "desc", "page", "search", "index", "default", "en-us", "utf-8"})
_SOURCE_MAP_REF = re.compile(r"[#@]\s*sourceMappingURL=(?!data:)([^\s'\"*]{1,300})")
_HTML_TYPES = ("text/html", "application/xhtml+xml")
_JS_TYPES = ("javascript", "ecmascript")


@dataclass
class Lead:
    key: str
    id: str
    kind: str
    klass: str
    severity: str
    origin: str
    host: str
    method: str
    path: str
    param: str = ""
    detail: str = ""
    evidence_id: str = ""
    count: int = 1
    seq: int = 0
    extra: Dict[str, Any] = field(default_factory=dict)

    @property
    def target(self) -> str:
        return f"{self.origin}{self.path}" if self.origin else self.path

    def line(self) -> str:
        param = f" param={self.param}" if self.param else ""
        seen = f" x{self.count}" if self.count > 1 else ""
        return (f"{self.id} [{self.severity}] {self.klass} {self.method} {self.host}{self.path}"
                f"{param}: {self.detail}{seen} (evidence {self.evidence_id or '-'})")

    def view(self) -> Dict[str, Any]:
        return {"id": self.id, "kind": self.kind, "class": self.klass, "severity": self.severity,
                "host": self.host, "method": self.method, "path": self.path, "param": self.param,
                "detail": self.detail, "evidence_id": self.evidence_id, "count": self.count}


def _canonical(label: str) -> str:
    from app.services.agent.coverage_classes import canonical_test_type

    return canonical_test_type(label) or label


def _detail(text: str, limit: int = 160) -> str:
    return ta.redact(text, limit)


# --------------------------------------------------------------------------
# per-exchange detectors
# --------------------------------------------------------------------------

def _request_values(request: Dict[str, Any], url: str) -> List[Tuple[str, str]]:
    pairs: List[Tuple[str, str]] = []
    try:
        pairs.extend(parse_qsl(urlsplit(url).query, keep_blank_values=False))
    except ValueError:
        pass
    text = ta.request_text(request, 16384)
    data = ta.json_object(text)
    if isinstance(data, dict):
        pairs.extend((str(k), v) for k, v in list(data.items())[:64] if isinstance(v, str))
    elif text and "=" in text and "json" not in ta.content_type(request.get("headers")):
        try:
            pairs.extend(parse_qsl(text, keep_blank_values=False))
        except ValueError:
            pass
    return [(str(k)[:64], str(v)) for k, v in pairs[:64]]


def _context(body: str, index: int) -> str:
    before = body[max(0, index - 2000):index]
    low = before.lower()
    if low.rfind("<script") > low.rfind("</script"):
        return "script"
    if before.rfind("<!--") > before.rfind("-->"):
        return "html_comment"
    if before.rfind("<") > before.rfind(">"):
        return "html_attribute"
    return "html_text"


def _reflections(request: Dict[str, Any], url: str, path: str, body: str) -> List[Dict[str, Any]]:
    out = []
    for name, value in _request_values(request, url):
        clean = value.strip()
        if (len(clean) < 4 or len(clean) > 200 or clean.lower() in _REFLECT_SKIP
                or "[redacted" in clean.lower() or (clean.isdigit() and len(clean) < 6)
                or clean in path):
            continue
        index = body.find(clean)
        if index < 0:
            continue
        meta = sorted({ch for ch in clean if ch in "<>\"'`"})
        out.append({"param": name, "context": _context(body, index), "raw_meta": "".join(meta)})
        if len(out) >= 4:
            break
    return out


def _first(patterns: Iterable[Tuple[str, "re.Pattern[str]"]], text: str) -> Optional[Tuple[str, str]]:
    for name, pattern in patterns:
        match = pattern.search(text)
        if match:
            return name, match.group(0)
    return None


# --------------------------------------------------------------------------
# s8: evidence for endpoint-level classes (OAuth, SAML, AI/LLM, business
# logic, race conditions) from what the exchange carried, not route words.
# Details name keys and shapes only, never values.
# --------------------------------------------------------------------------

_STATE_CHANGING = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_OAUTH_PARAMS = frozenset({"response_type", "client_id", "redirect_uri", "grant_type",
                           "code_challenge", "id_token_hint", "response_mode"})
_SAML_PARAMS = frozenset({"samlrequest", "samlresponse", "relaystate", "sigalg"})
_SAML_DOC = re.compile(r"urn:oasis:names:tc:SAML:[0-9.]+:(?:protocol|assertion)|<(?:saml2?p?|samlp):",
                       re.I)
_XML_SIGNATURE = re.compile(r"<(?:ds:)?Signature[\s>]|xmldsig#", re.I)
_SAML_FORM = re.compile(r"name=[\"']?(SAMLResponse|SAMLRequest)\b", re.I)
# Response keys that hold a running money or stock figure.
_LEDGER_KEYS = re.compile(r"\A(?:total|sub_?total|grand_?total|balance|amount|charged|credits?|"
                          r"points|wallet|remaining|stock|inventory|quantity|qty|count|price|"
                          r"discount|refund(?:ed)?)\Z", re.I)
_PRIVILEGED_KEYS = re.compile(r"role|admin|permission|scope|credit|balance|verified|plan|tier|"
                              r"owner|group|\Ais_|staff|superuser|approved|limit", re.I)
_STATE_KEYS = ("status", "state", "stage", "phase")
_ID_KEYS = ("id", "uuid", "_id")


def _request_pairs(request: Dict[str, Any], url: str) -> Tuple[Dict[str, Any], Any]:
    """Top-level request parameters (name -> value) and the parsed JSON body."""
    pairs: Dict[str, Any] = {}
    try:
        for key, value in parse_qsl(urlsplit(url).query, keep_blank_values=True)[:64]:
            pairs.setdefault(str(key)[:64], value)
    except ValueError:
        pass
    text = ta.request_text(request, 65536)
    data = ta.json_object(text)
    if isinstance(data, dict):
        for key, value in list(data.items())[:64]:
            pairs.setdefault(str(key)[:64], value)
    elif text and "=" in text and "json" not in ta.content_type(request.get("headers")):
        try:
            for key, value in parse_qsl(text, keep_blank_values=True)[:64]:
                pairs.setdefault(str(key)[:64], value)
        except ValueError:
            pass
    return pairs, data


def _numbers(value: Any, out: List[Tuple[str, Any]], key: str = "", depth: int = 0) -> None:
    if depth > 4 or len(out) >= 200:
        return
    if isinstance(value, dict):
        for k, v in list(value.items())[:60]:
            _numbers(v, out, str(k), depth + 1)
    elif isinstance(value, list):
        for v in value[:20]:
            _numbers(v, out, key, depth + 1)
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        out.append((key, value))


def _request_numbers(pairs: Dict[str, Any], data: Any) -> List[float]:
    found: List[Tuple[str, Any]] = []
    if isinstance(data, (dict, list)):
        _numbers(data, found)
    for value in pairs.values():
        if isinstance(value, str) and re.fullmatch(r"-?[0-9]{1,9}(?:\.[0-9]{1,4})?", value.strip()):
            found.append(("", float(value)))
    return [float(v) for _k, v in found]


def object_states(data: Any) -> List[Tuple[str, str]]:
    """(object id, state) pairs from a JSON response: top level and one level down.

    The id is kept as a short digest; the state is a short token. Used to see
    the same object move between states across requests."""
    out: List[Tuple[str, str]] = []
    candidates = [data] if isinstance(data, dict) else []
    if isinstance(data, dict):
        candidates += [v for v in list(data.values())[:20] if isinstance(v, dict)]
    elif isinstance(data, list):
        candidates += [v for v in data[:5] if isinstance(v, dict)]
    for obj in candidates[:10]:
        ident = next((obj.get(k) for k in _ID_KEYS if isinstance(obj.get(k), (str, int))
                      and not isinstance(obj.get(k), bool)), None)
        state = next((obj.get(k) for k in _STATE_KEYS if isinstance(obj.get(k), str)), None)
        if ident is None or not state or len(state) > 40:
            continue
        digest = hashlib.sha1(str(ident).encode(), usedforsecurity=False).hexdigest()[:12]
        out.append((digest, re.sub(r"[^A-Za-z0-9_.-]", "", state)[:40].lower()))
    return out


def evidence_signals(method: str, url: str, path: str, status: int, request: Dict[str, Any],
                     response: Dict[str, Any], body: str, ctype: str) -> List[Dict[str, Any]]:
    """Endpoint-class evidence in one exchange (kind, class, severity, param, detail)."""
    found: List[Dict[str, Any]] = []

    def add(kind: str, klass: str, severity: str, detail: str, param: str = "") -> None:
        found.append({"kind": kind, "class": klass, "severity": severity,
                      "param": param[:64], "detail": _detail(detail)})

    pairs, data = _request_pairs(request, url)
    lowered = {k.lower(): k for k in pairs}
    ok = 200 <= status < 300
    # OAuth / OIDC -----------------------------------------------------------
    protocol = sorted(set(lowered) & _OAUTH_PARAMS)
    if ("client_id" in lowered and len(protocol) >= 2) or set(protocol) - {"client_id"}:
        add("oauth_protocol", "oauth", "low",
            "OAuth/OIDC protocol parameters in the request: " + ", ".join(protocol[:5]))
    location = ta.lower_headers(response.get("headers")).get("location", "")
    if 300 <= status < 400 and location:
        try:
            loc = urlsplit(location)
            loc_keys = {k.lower() for k, _v in parse_qsl(loc.query, keep_blank_values=True)}
            loc_keys |= {k.lower() for k, _v in parse_qsl(loc.fragment, keep_blank_values=True)}
        except ValueError:
            loc, loc_keys = None, set()
        if loc is not None and (("code" in loc_keys and "state" in loc_keys)
                                or loc_keys & {"access_token", "id_token"}):
            # The input that named where the grant went (whatever it is called).
            carrier = ""
            for key, value in pairs.items():
                if isinstance(value, str) and loc.hostname and value.lower().startswith(
                        ("http://", "https://")) and (urlsplit(value).hostname or "") == loc.hostname:
                    carrier = key
                    break
            add("oauth_grant_redirect", "oauth", "medium",
                "redirect carries an authorization grant ("
                + ", ".join(sorted(loc_keys & {"code", "state", "access_token", "id_token"}))
                + ")" + (f"; destination taken from {carrier}" if carrier else ""), carrier)
    resp = ta.json_object(body) if body and ("json" in ctype or body.lstrip()[:1] in "{[") else None
    if ok and isinstance(resp, dict):
        if (("access_token" in resp or "id_token" in resp)
                and ("token_type" in resp or "expires_in" in resp)):
            add("oauth_token_response", "oauth", "low",
                "token endpoint response (access_token/id_token with token_type or expires_in)")
        if "authorization_endpoint" in resp and ("issuer" in resp or "token_endpoint" in resp):
            add("oidc_discovery", "oauth", "low", "OAuth/OIDC discovery document served")
    # SAML -------------------------------------------------------------------
    saml = sorted(set(lowered) & _SAML_PARAMS)
    if saml:
        add("saml_message", "saml_sso", "low",
            "SAML protocol parameters in the request: " + ", ".join(lowered[k] for k in saml[:3]))
    elif body and (_SAML_FORM.search(body[:65536])
                   or (_SAML_DOC.search(body[:65536]) and _XML_SIGNATURE.search(body[:65536]))):
        add("saml_message", "saml_sso", "low", "response carries a SAML message or signed assertion")
    # AI / LLM (the g1 classifier, strong signals only) -----------------------
    try:
        from app.services.agent.ai_surface import _classify

        kinds, inds, _weak, _weak_inds, _streaming, _field = _classify(
            method, path, request, response, ta.request_text(request, 65536), body, set(), set())
    except Exception:
        kinds, inds = set(), set()
    if kinds:
        add("ai_surface", "llm_ai", "medium" if {"agent_tools", "mcp_server"} & kinds else "low",
            "AI surface (" + ", ".join(sorted(kinds)) + "): " + ", ".join(sorted(inds)[:4]))
    # Business logic / race conditions ----------------------------------------
    if method in _STATE_CHANGING and ok and isinstance(resp, (dict, list)):
        leaves: List[Tuple[str, Any]] = []
        _numbers(resp, leaves)
        sent = _request_numbers(pairs, data)
        ledger = sorted({k for k, _v in leaves if _LEDGER_KEYS.match(k)})
        fractional = any(isinstance(v, float) for _k, v in leaves)
        echoed = bool(sent) and any(float(v) == n for _k, v in leaves for n in sent)
        if ledger or (echoed and fractional):
            detail = ("state-changing request answered with "
                      + (f"running figures ({', '.join(ledger[:4])})" if ledger
                         else "its own numbers echoed next to a computed amount"))
            add("ledger_response", "business_logic", "low", detail)
            add("ledger_response_race", "race_condition", "low",
                detail + "; check concurrent replays")
        if isinstance(resp, dict) and isinstance(data, dict) and data and method != "DELETE":
            sent_keys = {str(k) for k in data}
            if sent_keys <= set(resp):
                extra = sorted(set(map(str, resp)) - sent_keys)
                privileged = [k for k in extra if _PRIVILEGED_KEYS.search(k)]
                if len(extra) >= 2:
                    add("write_echoes_object", "business_logic", "medium" if privileged else "low",
                        "write returns the whole object (" + str(len(extra)) + " fields not sent"
                        + (", incl. " + ", ".join(privileged[:4]) if privileged else "")
                        + "): test which unsent fields the server accepts")
    return found


def detect(row: Dict[str, Any], record: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Signals in one recorded exchange: dicts with kind, class, severity, param, detail."""
    request, response = ta.parts_of(record)
    url = str(request.get("url") or row.get("url") or "")
    path = ta.url_path(url)
    try:
        status = int(response.get("status") or row.get("status") or 0)
    except (TypeError, ValueError):
        status = 0
    rh = ta.lower_headers(response.get("headers"))
    ctype = ta.content_type(response.get("headers"))
    body, _complete = ta.response_text(response)
    meta = record.get("traffic_meta") if isinstance(record.get("traffic_meta"), dict) else {}
    found: List[Dict[str, Any]] = []

    def add(kind: str, klass: str, severity: str, detail: str, param: str = "", **extra: Any):
        found.append({"kind": kind, "class": _canonical(klass), "severity": severity,
                      "param": param[:64], "detail": _detail(detail), **extra})

    if body and any(t in ctype for t in _HTML_TYPES) and 200 <= status < 400:
        for hit in _reflections(request, url, path, body):
            raw = hit["raw_meta"]
            add("reflected_parameter", "reflected_xss", "medium" if raw else "low",
                f"value of {hit['param']} echoed into {hit['context']}"
                + (f" with {raw} unescaped" if raw else ""), hit["param"])
    if body:
        sql = _first(_SQL_ERRORS, body)
        if sql:
            add("sql_error", "sqli", "medium", f"{sql[0]} database error text: {sql[1][:80]}",
                name=sql[0])
        tpl = _first(_TEMPLATE_ERRORS, body)
        if tpl:
            add("template_error", "ssti", "medium", f"{tpl[0]} template error text: {tpl[1][:80]}",
                name=tpl[0])
        stack = _first(_STACK_TRACES, body)
        if stack:
            add("stack_trace", "surface_review", "low", f"{stack[0]} stack trace in response",
                name=stack[0])
    if (status == 200 and path.lower().endswith(".map") and body
            and '"mappings"' in body[:4096] and '"sources"' in body[:4096]):
        add("source_map", "js_secret_review", "medium",
            "source map served (original source paths and code may be readable)")
    elif status == 200 and (rh.get("sourcemap") or rh.get("x-sourcemap")
                            or (body and any(t in ctype for t in _JS_TYPES)
                                and _SOURCE_MAP_REF.search(body[-2048:]))):
        add("source_map_reference", "js_secret_review", "low",
            "script names a source map; fetch it to see whether it is served")
    origin = ta.lower_headers(request.get("headers")).get("origin", "").strip()
    acao = rh.get("access-control-allow-origin", "").strip()
    credentials = rh.get("access-control-allow-credentials", "").strip().lower() == "true"
    if credentials and acao and acao != "*":
        req_host = (urlsplit(url).hostname or "").lower()
        if acao.lower() == "null":
            add("cors_null_origin", "cors", "medium",
                "Access-Control-Allow-Origin: null with credentials")
        elif origin and acao.lower() == origin.lower() and \
                (urlsplit(origin).hostname or "").lower() != req_host:
            add("cors_reflected_origin", "cors", "high",
                "foreign Origin reflected in Access-Control-Allow-Origin with credentials")
    for jwt in meta.get("jwt") or []:
        if not isinstance(jwt, dict):
            continue
        where = str(jwt.get("where") or "")
        sent = where.startswith("request")
        if jwt.get("unsigned"):
            accepted = sent and 200 <= status < 300
            add("jwt_unsigned", "jwt", "high" if accepted else "medium",
                f"unsigned JWT (alg={jwt.get('alg')}) in {where}"
                + (" and the request succeeded" if accepted else ""), name=where)
        if jwt.get("placeholder_secret"):
            add("jwt_placeholder_secret", "jwt", "high",
                f"JWT in {where} verifies with a well-known placeholder HMAC secret", name=where)
        for header in ("jku", "x5u", "jwk"):
            if jwt.get(header):
                add("jwt_key_header", "jwt", "medium", f"JWT header carries {header} (key URL or "
                    f"embedded key): test whether the server trusts it", name=header)
        if jwt.get("no_exp") and not sent:
            add("jwt_no_expiry", "jwt", "low", f"JWT issued in {where} has no exp claim", name=where)
    https = url.lower().startswith("https://")
    for cookie in meta.get("set_cookies") or []:
        if not isinstance(cookie, dict) or not cookie.get("session") or cookie.get("cleared"):
            continue
        missing = []
        if not cookie.get("httponly"):
            missing.append("HttpOnly")
        if https and not cookie.get("secure"):
            missing.append("Secure")
        if not cookie.get("samesite"):
            missing.append("SameSite")
        elif cookie.get("samesite") == "none" and not cookie.get("secure"):
            missing.append("Secure with SameSite=None")
        if missing:
            add("session_cookie_flags", "surface_review",
                "medium" if "HttpOnly" in missing else "low",
                f"session cookie {cookie.get('name')} set without {', '.join(missing)}",
                name=str(cookie.get("name") or "")[:64])
    try:
        found.extend(evidence_signals(str(request.get("method") or row.get("method") or "GET").upper(),
                                      url, path, status, request, response, body, ctype))
    except Exception:
        logger.debug("evidence signals skipped", exc_info=True)
    kinds = meta.get("secret_kinds") or []
    if kinds and 200 <= status < 300:
        add("secret_in_response", "js_secret_review", "high",
            f"secret-shaped value(s) in the response body: {', '.join(kinds[:4])} (redacted)",
            name=",".join(kinds[:4]))
    return found


# --------------------------------------------------------------------------
# the per-run book
# --------------------------------------------------------------------------

class LeadBook:
    """Deduped, capped passive leads of one (organization, session)."""

    def __init__(self, organization_id: Any, session_id: str, namespace: str = "") -> None:
        self.organization_id = organization_id
        self.session_id = str(session_id)
        self.namespace = namespace
        self._lock = threading.RLock()
        self._refreshing = threading.Lock()
        self._seen: "OrderedDict[str, None]" = OrderedDict()
        self.leads: "OrderedDict[str, Lead]" = OrderedDict()
        self.summaries: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
        self.shown: set = set()
        self.pending: List[str] = []
        self.dropped = 0
        self.backlog = 0
        self.scan_truncated = False
        self.out_of_scope = 0
        self._seq = 0
        self._gap_signature = ""
        self._states: "OrderedDict[Tuple[str, str], str]" = OrderedDict()

    # -- adding -------------------------------------------------------------
    def add(self, *, kind: str, klass: str, severity: str, origin: str, host: str, method: str,
            path: str, param: str = "", detail: str = "", evidence_id: str = "",
            name: str = "", **extra: Any) -> Optional[Lead]:
        key = "|".join((kind, host, method, path, param or name))
        with self._lock:
            lead = self.leads.get(key)
            if lead is not None:
                lead.count += 1
                if SEVERITY_RANK.get(severity, 3) < SEVERITY_RANK.get(lead.severity, 3):
                    lead.severity = severity
                    lead.detail = detail or lead.detail
                    lead.evidence_id = evidence_id or lead.evidence_id
                return lead
            if len(self.leads) >= MAX_LEADS:
                self.dropped += 1
                return None
            self._seq += 1
            lead = Lead(key=key, id="PL" + hashlib.sha1(key.encode(), usedforsecurity=False)
                        .hexdigest()[:8], kind=kind, klass=klass, severity=severity,
                        origin=origin, host=host, method=method, path=path, param=param,
                        detail=detail, evidence_id=evidence_id, seq=self._seq, extra=extra)
            self.leads[key] = lead
            return lead

    def _remember_summary(self, row: Dict[str, Any], record: Dict[str, Any]) -> None:
        from app.services.agent.access_gaps import summarize

        summary = summarize(row, record)
        if summary is None:
            return
        self.summaries[str(row.get("id"))] = summary
        while len(self.summaries) > MAX_SUMMARIES:
            self.summaries.popitem(last=False)

    def refresh(self, store: Any) -> int:
        """Read new exchanges (at most ``BATCH``); returns how many were read.

        One refresh at a time per book; a concurrent caller skips (the hunt
        planner and the commander may ask at once)."""
        if not self._refreshing.acquire(blocking=False):
            return 0
        try:
            return self._refresh(store)
        finally:
            self._refreshing.release()

    def _refresh(self, store: Any) -> int:
        found = store.index().scan("", subdomains=True, oldest_first=False, limit=SCAN_LIMIT)
        rows = [r for r in found["rows"] if str(r.get("id")) not in self._seen]
        self.scan_truncated = bool(found.get("truncated"))
        todo = list(reversed(rows))[:BATCH]  # oldest new first: follows sessions in order
        self.backlog = max(0, len(rows) - len(todo))
        read = 0
        for row in todo:
            artifact_id = str(row.get("id"))
            record = ta.peek_record(store, artifact_id)
            with self._lock:
                self._seen[artifact_id] = None
                while len(self._seen) > SCAN_LIMIT * 3:
                    self._seen.popitem(last=False)
            if record is None or record.get("kind") != "http_exchange":
                continue
            read += 1
            self.ingest(artifact_id, row, record)
        return read

    def ingest(self, artifact_id: str, row: Dict[str, Any], record: Dict[str, Any]) -> None:
        """Detect and book the signals of one recorded exchange."""
        try:
            signals = detect(row, record)
        except Exception:
            logger.debug("passive signal detection failed", exc_info=True)
            signals = []
        request, _response = ta.parts_of(record)
        url = str(request.get("url") or row.get("url") or "")
        parts = urlsplit(url)
        origin = f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else ""
        host = (parts.hostname or str(row.get("host") or "")).lower()
        method = str(request.get("method") or row.get("method") or "GET").upper()[:10]
        path = ta.template_path(ta.url_path(url))
        try:
            signals.extend(self._state_transitions(host, method, record))
        except Exception:
            logger.debug("state transition tracking skipped", exc_info=True)
        for signal in signals:
            self.add(kind=signal.pop("kind"), klass=signal.pop("class"),
                     severity=signal.pop("severity"), origin=origin, host=host,
                     method=method, path=path, evidence_id=artifact_id, **signal)
        with self._lock:
            self._remember_summary(row, record)

    def _state_transitions(self, host: str, method: str, record: Dict[str, Any]) -> List[Dict[str, Any]]:
        """s8: the same object seen in two states, changed by this request.

        Keeps (host, object-id digest) -> last state, at most ``MAX_STATES``."""
        _request, response = ta.parts_of(record)
        try:
            status = int(response.get("status") or 0)
        except (TypeError, ValueError):
            status = 0
        if not 200 <= status < 300:
            return []
        body, _complete = ta.response_text(response)
        if not body or body.lstrip()[:1] not in "{[":
            return []
        data = ta.json_object(body)
        out: List[Dict[str, Any]] = []
        with self._lock:
            for digest, state in object_states(data):
                key = (host, digest)
                before = self._states.get(key)
                self._states[key] = state
                self._states.move_to_end(key)
                while len(self._states) > MAX_STATES:
                    self._states.popitem(last=False)
                if before and before != state and method in _STATE_CHANGING and not out:
                    detail = (f"request moved an object from state {before} to {state}: "
                              f"test step skipping, replay and concurrent use")
                    out.append({"kind": "state_transition", "class": "business_logic",
                                "severity": "medium", "param": "", "detail": _detail(detail)})
                    out.append({"kind": "state_transition_race", "class": "race_condition",
                                "severity": "low", "param": "", "detail": _detail(detail)})
        return out

    def refresh_access_gaps(self) -> List[Lead]:
        from app.services.agent.access_gaps import analyze, gaps_enabled

        if not gaps_enabled():
            return []
        with self._lock:
            rows = list(self.summaries.values())
        signature = f"{len(rows)}:{next(reversed(self.summaries), '') if rows else ''}"
        if signature == self._gap_signature:
            return [lead for lead in self.leads.values() if lead.kind.startswith("access_")]
        self._gap_signature = signature
        out = []
        for gap in analyze(rows):
            lead = self.add(**gap)
            if lead is not None and lead.count == 1:
                out.append(lead)
        return [lead for lead in self.leads.values() if lead.kind.startswith("access_")]

    # -- paging -------------------------------------------------------------
    def unshown(self) -> List[Lead]:
        with self._lock:
            rows = [lead for lead in self.leads.values() if lead.id not in self.shown]
        rows.sort(key=lambda lead: (SEVERITY_RANK.get(lead.severity, 3), lead.seq))
        return rows

    def take(self, limit: int = PAGE, allow: Any = None) -> Tuple[List[Lead], int]:
        """The next page of unshown leads (offered, not yet marked shown) and the rest.

        ``allow(host)``: leads on hosts outside the run's scope are dropped from
        paging (marked shown, counted) so they never steer the planner."""
        rows = self.unshown()
        if allow is not None:
            outside = [lead for lead in rows if not allow(lead.host)]
            if outside:
                with self._lock:
                    self.shown.update(lead.id for lead in outside)
                    self.out_of_scope += len(outside)
                rows = [lead for lead in rows if allow(lead.host)]
        page = rows[:max(0, int(limit))]
        with self._lock:
            self.pending = [lead.id for lead in page]
        return page, max(0, len(rows) - len(page))

    def commit(self) -> None:
        with self._lock:
            self.shown.update(self.pending)
            self.pending = []

    def rollback(self) -> None:
        with self._lock:
            self.pending = []

    def by_id(self, lead_id: str) -> Optional[Lead]:
        with self._lock:
            return next((lead for lead in self.leads.values() if lead.id == lead_id), None)

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {"leads": len(self.leads), "shown": len(self.shown), "dropped": self.dropped,
                    "backlog": self.backlog, "scan_truncated": self.scan_truncated,
                    "out_of_scope": self.out_of_scope,
                    "exchanges_read": len(self._seen)}


_BOOKS: "OrderedDict[Tuple[str, str], LeadBook]" = OrderedDict()
_BOOKS_LOCK = threading.Lock()


def enabled() -> bool:
    try:
        from app.core.config import settings
    except Exception:  # pragma: no cover
        return True
    return bool(getattr(settings, "AGENT_PASSIVE_LEADS", True))


def book_for(organization_id: Any, session_id: Any, store: Any = None) -> Optional[LeadBook]:
    """The run's book; None without both ids. A store of another namespace resets it."""
    if not organization_id or not session_id:
        return None
    key = (str(organization_id), str(session_id))
    namespace = str(getattr(store, "namespace", "") or "")
    with _BOOKS_LOCK:
        book = _BOOKS.get(key)
        if book is not None and namespace and book.namespace and book.namespace != namespace:
            book = None  # never mix two evidence namespaces in one book
        if book is None:
            book = _BOOKS[key] = LeadBook(organization_id, str(session_id), namespace)
            while len(_BOOKS) > MAX_BOOKS:
                _BOOKS.popitem(last=False)
        else:
            _BOOKS.move_to_end(key)
        if namespace and not book.namespace:
            book.namespace = namespace
        return book


def forget(organization_id: Any, session_id: Any) -> None:
    with _BOOKS_LOCK:
        _BOOKS.pop((str(organization_id), str(session_id)), None)


def _context_ids() -> Tuple[Any, Any]:
    from app.services.agent.tools import current_organization_id, current_session_id

    return current_organization_id.get(), current_session_id.get()


def refresh_for_manager(manager: Any) -> Optional[LeadBook]:
    """Blocking: refresh the calling run's book from its evidence store."""
    if not enabled():
        return None
    organization_id, session_id = _context_ids()
    if not organization_id or not session_id:
        return None
    from app.services.agent.evidence_store import evidence_store

    store = evidence_store(manager)
    book = book_for(organization_id, session_id, store)
    if book is None:
        return None
    book.refresh(store)
    gaps = book.refresh_access_gaps()
    if gaps:
        try:
            from app.services.agent.access_gaps import mark_matrix_priority

            mark_matrix_priority(getattr(manager, "_engagement_brain", None), gaps)
        except Exception:
            logger.debug("access gap matrix marking skipped", exc_info=True)
    return book


def next_page(manager: Any, limit: int = PAGE) -> Tuple[List[Lead], int, Optional[LeadBook]]:
    """Blocking: refresh, then (page, remaining, book) for one planning round."""
    try:
        book = refresh_for_manager(manager)
    except Exception:
        logger.debug("passive leads refresh failed", exc_info=True)
        return [], 0, None
    if book is None:
        return [], 0, None
    page, remaining = book.take(limit, scope_filter(manager))
    return page, remaining, book


def scope_filter(manager: Any) -> Any:
    """host -> in the run's assessment scope (side-effect free); None when unknown."""
    try:
        from app.services.agent.assessment_scope import allowed_hosts

        scope = {str(item).lower().rstrip(".") for item in (allowed_hosts(manager) or [])}
    except Exception:
        return None
    if not scope:
        return None

    def _allowed(host: str) -> bool:
        name = str(host or "").lower().rstrip(".")
        return name in scope or any(item.startswith("*.") and name.endswith(item[1:])
                                    and name != item[2:] for item in scope)

    return _allowed


def render(page: List[Lead], remaining: int, env: Any = None,
           fact_ids: Optional[Dict[str, str]] = None) -> str:
    """The planner block for one page of leads, or "" when there is none."""
    if not page:
        return ""
    from app.services.agent.content_shield import DataEnvelope, neutralize_markers

    env = env or DataEnvelope()
    fact_ids = fact_ids or {}
    lines: List[str] = []
    used = 0
    for index, lead in enumerate(page[:PAGE]):
        cite = f" (cite {fact_ids[lead.id]})" if lead.id in fact_ids else ""
        line = neutralize_markers(lead.line() + cite)[:400]
        size = len(line.encode("utf-8")) + 1
        if used + size > MAX_BLOCK_BYTES:
            remaining += len(page) - index
            break
        lines.append(line)
        used += size
    if remaining:
        lines.append(f"... {remaining} more passive lead(s) not shown yet; they come in later "
                     f"rounds, {PAGE} at a time, highest severity first.")
    return f"{HEADER}\n{env.intro()}\n{env.wrap(chr(10).join(lines), 'passive_leads')}"


# --------------------------------------------------------------------------
# hypothesis seeding (canonical classes -> specialists)
# --------------------------------------------------------------------------

_CLASS_SPECIALIST = {
    "sqli": "sqli", "reflected_xss": "xss", "xss": "xss", "ssti": "server_injection",
    "cors": "api_authz", "jwt": "auth_logic", "js_secret_review": "js_secrets",
    "surface_review": "web_recon", "authz": "api_authz",
    "business_logic": "business_logic", "race_condition": "business_logic",
    # v4: oauth/saml_sso leads go where their cells go (the SSO lane).
    "oauth": "saml_sso", "saml_sso": "saml_sso", "llm_ai": "agent_tools",
}


# A write that returns the whole object is a mass-assignment (BOPLA) lead: the
# API authorization lane owns it.
_KIND_SPECIALIST = {"write_echoes_object": "api_authz"}


def seed_hypotheses(brain: Any, leads: Iterable[Lead]) -> int:
    """Open hypotheses for high/medium leads (bounded, idempotent by lead id)."""
    from app.services.agent.engagement_brain import Hypothesis

    known = {h.id for h in getattr(brain, "hypotheses", []) or []}
    existing = sum(1 for h in brain.hypotheses if str(h.id).startswith("passive-"))
    added = 0
    for lead in leads:
        if lead.severity not in ("high", "medium"):
            continue
        hid = f"passive-{lead.id}"
        if hid in known:
            continue
        if existing + added >= MAX_HYPOTHESES:
            break
        brain.hypotheses.append(Hypothesis(
            id=hid,
            title=f"Passive lead ({lead.klass}): {lead.method} {lead.path}"[:300],
            assumption=f"Recorded traffic showed: {lead.detail}"[:1000],
            test=("Re-send the request from evidence " + (lead.evidence_id or "-")
                  + " and test the signal directly; the recorded exchange is a lead, not proof."),
            pass_criteria="A fresh request this run shows the issue with its own evidence id",
            kill_criteria="Fresh requests do not reproduce the signal",
            specialist=_KIND_SPECIALIST.get(lead.kind) or _CLASS_SPECIALIST.get(lead.klass, "explorer"),
            priority="high" if lead.severity == "high" else "medium",
            target=lead.target,
            parameter=lead.param,
            source="runtime",
            methodology_id=f"passive_lead:{lead.kind}",
        ))
        known.add(hid)
        added += 1
    return added


def seed_for_manager(manager: Any, brain: Any) -> int:
    """Blocking: seed hypotheses from this run's book (no refresh beyond one batch)."""
    if not enabled():
        return 0
    try:
        book = refresh_for_manager(manager)
        if book is None:
            return 0
        with book._lock:
            leads = list(book.leads.values())
        from app.services.agent.access_gaps import gaps_enabled, mark_matrix_priority

        if gaps_enabled():
            mark_matrix_priority(brain, [lead for lead in leads if lead.kind.startswith("access_")])
        try:
            from app.services.agent.coverage_cells import seed_lead_endpoint_cells

            in_scope = scope_filter(manager)
            seed_lead_endpoint_cells(brain, [lead for lead in leads
                                             if in_scope is None or in_scope(lead.host)])
        except Exception:
            logger.debug("passive lead cells skipped", exc_info=True)
        return seed_hypotheses(brain, leads)
    except Exception:
        logger.debug("passive lead seeding skipped", exc_info=True)
        return 0


def _purge_hook(ctx) -> None:
    forget(ctx.organization_id, ctx.session_id)


from app.services.agent.session_purge import register as _register_purge  # noqa: E402

_register_purge("passive_signals", _purge_hook, durable=False)


__all__ = ["HEADER", "Lead", "LeadBook", "PAGE", "book_for", "detect", "enabled", "forget",
           "next_page", "refresh_for_manager", "render", "seed_for_manager", "seed_hypotheses"]
