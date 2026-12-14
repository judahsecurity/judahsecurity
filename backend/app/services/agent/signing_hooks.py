"""Declarative signing hooks for signed APIs (parity T10).

Some targets only accept requests signed by the client: an HMAC over the
method, path, a timestamp and the body in a header, or a short-lived JWT. An
operator describes the signature once and the assessment transport signs
every matching in-scope request the agent sends.

Why a DSL and not scripts: ARTEX runs operator-written hooks in an embedded
script VM. Prowl's backend is a multi-tenant Python service that also holds
model keys, tenant data and the platform database; running operator Python in
that process (or a Python "sandbox" in it) would hand every operator with
hook-write access the whole backend. A small declarative step list covers the
common signing schemes, cannot loop, cannot read files or the network, cannot
see other tenants' secrets, and can be validated and previewed before use.

Spec (validated by ``validate_spec``)::

    {"steps": [
      {"type": "timestamp", "var": "ts", "format": "unix", "header": "X-Ts"},
      {"type": "nonce", "var": "nonce", "encoding": "hex", "bytes": 16},
      {"type": "hmac", "var": "sig", "algorithm": "sha256", "secret": "api_secret",
       "template": "{method}\\n{path}\\n{ts}\\n{body_sha256}", "encoding": "hex",
       "header": "X-Signature", "prefix": ""},
      {"type": "jwt", "algorithm": "HS256", "secret": "jwt_key",
       "claims": {"sub": "tester", "iat": "$now", "exp": "$now+300"},
       "source_header": "Authorization", "header": "Authorization", "prefix": "Bearer "},
      {"type": "set_header", "header": "X-Auth", "value": "t={ts},sig={sig}"}
    ]}

Template variables: ``{method} {host} {path} {query} {sorted_query}
{path_query} {body} {body_sha256} {body_md5} {header:Name}`` and every
``var`` an earlier step set. ``{{`` and ``}}`` are literal braces. Secrets are
referenced by name; their values live encrypted in the hook version and never
appear in a template, a preview or an API response.

JWT: without ``source_header`` the token is built from ``claims``. With it,
the request's existing token (after ``prefix``) is decoded and its claims kept,
``claims`` overriding them, then re-signed with the stored HS secret. Claim
values ``$now`` and ``$now+N`` / ``$now-N`` are unix times; other strings are
templates.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets as _secrets
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit

from app.services.agent.rewrite_rules import Message, header_protected

STEP_TYPES = ("timestamp", "nonce", "hmac", "jwt", "set_header")
HMAC_ALGORITHMS = {"sha256": hashlib.sha256, "sha1": hashlib.sha1, "sha512": hashlib.sha512}
JWT_ALGORITHMS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
MAX_STEPS = 12
MAX_TEMPLATE = 2000
MAX_SECRET = 4096
FAIL_MODES = ("open", "closed")
_VAR = re.compile(r"^[a-z_][a-z0-9_]{0,31}$")
_HEADER_NAME = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$")
_PLACEHOLDER = re.compile(r"\{\{|\}\}|\{([a-z_][a-z0-9_]*)(?::([A-Za-z0-9-]{1,64}))?\}")
_BUILTINS = frozenset({"method", "host", "path", "query", "sorted_query", "path_query", "body",
                       "body_sha256", "body_md5", "header"})
_NOW = re.compile(r"^\$now(?:([+-])(\d{1,9}))?$")


class SigningError(Exception):
    pass


class SigningRefused(RuntimeError):
    """A fail-closed hook could not sign: the request must not be sent."""


def _template_vars(template: str) -> set[str]:
    names = set()
    for match in _PLACEHOLDER.finditer(template):
        if match.group(1):
            names.add(match.group(1))
    leftover = _PLACEHOLDER.sub("", template)
    if "{" in leftover or "}" in leftover:
        raise ValueError("template has an unmatched brace (use {{ and }} for literal braces)")
    return names


def _check_template(template: Any, known: set[str], what: str) -> str:
    if not isinstance(template, str) or len(template) > MAX_TEMPLATE:
        raise ValueError(f"{what} must be text of at most {MAX_TEMPLATE} characters")
    for name in _template_vars(template):
        if name not in _BUILTINS and name not in known:
            raise ValueError(f"{what} uses unknown variable {{{name}}}")
    return template


def _check_header(name: Any, *, required: bool) -> str:
    text = str(name or "").strip()
    if not text:
        if required:
            raise ValueError("header is required")
        return ""
    if not _HEADER_NAME.match(text) or header_protected(text):
        raise ValueError(f"header {text} cannot be set by a hook")
    return text


def validate_spec(spec: Any, secret_names: set[str]) -> dict:
    """A clean spec from untrusted input, or ``ValueError``."""
    if not isinstance(spec, dict):
        raise ValueError("spec must be an object")
    steps = spec.get("steps")
    if not isinstance(steps, list) or not 1 <= len(steps) <= MAX_STEPS:
        raise ValueError(f"steps must be a list of 1 to {MAX_STEPS}")
    known: set[str] = set()
    out = []
    for raw in steps:
        if not isinstance(raw, dict):
            raise ValueError("each step must be an object")
        kind = str(raw.get("type") or "")
        if kind not in STEP_TYPES:
            raise ValueError(f"step type must be one of {', '.join(STEP_TYPES)}")
        step: dict = {"type": kind}
        var = str(raw.get("var") or "").strip()
        if var:
            if not _VAR.match(var) or var in _BUILTINS:
                raise ValueError(f"invalid variable name {var!r}")
            step["var"] = var
        header = _check_header(raw.get("header"), required=kind == "set_header")
        if header:
            step["header"] = header
        if kind == "timestamp":
            fmt = str(raw.get("format") or "unix")
            if fmt not in ("unix", "unix_ms", "iso8601"):
                raise ValueError("timestamp format must be unix, unix_ms or iso8601")
            step["format"] = fmt
        elif kind == "nonce":
            encoding = str(raw.get("encoding") or "hex")
            if encoding not in ("hex", "uuid", "base64url"):
                raise ValueError("nonce encoding must be hex, uuid or base64url")
            step["encoding"] = encoding
            step["bytes"] = max(8, min(64, int(raw.get("bytes") or 16)))
        elif kind == "hmac":
            algorithm = str(raw.get("algorithm") or "sha256").lower()
            if algorithm not in HMAC_ALGORITHMS:
                raise ValueError(f"hmac algorithm must be one of {', '.join(HMAC_ALGORITHMS)}")
            encoding = str(raw.get("encoding") or "hex")
            if encoding not in ("hex", "base64", "base64url"):
                raise ValueError("hmac encoding must be hex, base64 or base64url")
            secret = str(raw.get("secret") or "")
            if secret not in secret_names:
                raise ValueError(f"hmac secret {secret!r} is not defined")
            step.update(algorithm=algorithm, encoding=encoding, secret=secret,
                        template=_check_template(raw.get("template"), known, "hmac template"),
                        prefix=str(raw.get("prefix") or "")[:64])
        elif kind == "jwt":
            algorithm = str(raw.get("algorithm") or "HS256").upper()
            if algorithm not in JWT_ALGORITHMS:
                raise ValueError(f"jwt algorithm must be one of {', '.join(JWT_ALGORITHMS)}")
            secret = str(raw.get("secret") or "")
            if secret not in secret_names:
                raise ValueError(f"jwt secret {secret!r} is not defined")
            claims = raw.get("claims") or {}
            if not isinstance(claims, dict) or len(claims) > 30:
                raise ValueError("claims must be an object of at most 30 entries")
            for key, value in claims.items():
                if isinstance(value, str) and not _NOW.match(value):
                    _check_template(value, known, f"claim {key}")
                elif not isinstance(value, (str, int, float, bool, type(None), list, dict)):
                    raise ValueError(f"claim {key} has an unsupported value")
            step.update(algorithm=algorithm, secret=secret, claims=claims,
                        source_header=_check_header(raw.get("source_header"), required=False),
                        prefix=str(raw.get("prefix") or "")[:64])
        else:  # set_header
            step["value"] = _check_template(raw.get("value"), known, "header value")
        if kind in ("hmac", "jwt", "timestamp", "nonce") and not (var or header):
            raise ValueError(f"a {kind} step needs a var, a header, or both")
        if var:
            known.add(var)
        out.append(step)
    return {"steps": out}


def validate_secrets(raw: Any) -> dict:
    if raw in (None, ""):
        return {}
    if not isinstance(raw, dict) or len(raw) > 10:
        raise ValueError("secrets must be an object of at most 10 entries")
    out = {}
    for name, value in raw.items():
        if not _VAR.match(str(name)):
            raise ValueError(f"invalid secret name {name!r}")
        text = str(value or "")
        if len(text) > MAX_SECRET:
            raise ValueError(f"secret {name} is too long")
        out[str(name)] = text
    return out


# ---------------------------------------------------------------------------
# Execution
# ---------------------------------------------------------------------------


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _render(template: str, message: Message, variables: dict) -> str:
    parts = urlsplit(message.url)
    body = message.body or b""

    def builtin(name: str, arg: Optional[str]) -> str:
        if name == "method":
            return message.method.upper()
        if name == "host":
            return (parts.hostname or "").lower()
        if name == "path":
            return parts.path or "/"
        if name == "query":
            return parts.query
        if name == "sorted_query":
            return urlencode(sorted(parse_qsl(parts.query, keep_blank_values=True)))
        if name == "path_query":
            return (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        if name == "body":
            return body.decode("utf-8", "replace")
        if name == "body_sha256":
            return hashlib.sha256(body).hexdigest()
        if name == "body_md5":
            return hashlib.md5(body, usedforsecurity=False).hexdigest()  # noqa: S324 - a signing input, not security
        if name == "header":
            if not arg:
                raise SigningError("{header:Name} needs a header name")
            return message.header(arg)
        raise SigningError(f"unknown variable {name}")

    def replace(match: re.Match) -> str:
        token = match.group(0)
        if token == "{{":
            return "{"
        if token == "}}":
            return "}"
        name, arg = match.group(1), match.group(2)
        if name in variables:
            return str(variables[name])
        return builtin(name, arg)

    return _PLACEHOLDER.sub(replace, template)


def _set_header(headers: list, name: str, value: str) -> list:
    if any(ch in value for ch in "\r\n\0"):
        raise SigningError(f"value for {name} contains a line break")
    lowered = name.lower()
    return [(k, v) for k, v in headers if k.lower() != lowered] + [(name, value)]


def _claim_value(value: Any, now: float, message: Message, variables: dict) -> Any:
    if isinstance(value, str):
        match = _NOW.match(value)
        if match:
            delta = int(match.group(2) or 0) * (-1 if match.group(1) == "-" else 1)
            return int(now) + delta
        return _render(value, message, variables)
    return value


def jwt_sign(header: dict, claims: dict, secret: str, algorithm: str = "HS256") -> str:
    digest = JWT_ALGORITHMS[algorithm]
    head = _b64url(json.dumps(header, separators=(",", ":")).encode())
    body = _b64url(json.dumps(claims, separators=(",", ":")).encode())
    signing_input = f"{head}.{body}".encode()
    signature = hmac.new(secret.encode(), signing_input, digest).digest()
    return f"{head}.{body}.{_b64url(signature)}"


def run_steps(spec: dict, secrets: dict, message: Message, *,
              now: Optional[float] = None,
              nonce_source: Optional[Callable[[int], bytes]] = None) -> tuple[Message, dict]:
    """Sign ``message``. Returns the signed message and a trace for previews
    (variables, canonical strings and the headers set; never secret values)."""
    now = time.time() if now is None else float(now)
    nonce_source = nonce_source or _secrets.token_bytes
    variables: dict = {}
    trace: dict = {"steps": [], "headers_set": []}
    headers = list(message.headers)
    for step in spec.get("steps") or []:
        kind = step["type"]
        current = Message(message.method, message.url, headers, message.body, message.status)
        value: str
        info: dict = {"type": kind}
        if kind == "timestamp":
            fmt = step.get("format", "unix")
            value = (str(int(now)) if fmt == "unix" else str(int(now * 1000)) if fmt == "unix_ms"
                     else datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
        elif kind == "nonce":
            raw = nonce_source(int(step.get("bytes") or 16))
            encoding = step.get("encoding", "hex")
            value = (raw.hex() if encoding == "hex" else _b64url(raw) if encoding == "base64url"
                     else str(uuid.UUID(bytes=(raw + b"\0" * 16)[:16], version=4)))
        elif kind == "hmac":
            if step["secret"] not in secrets or not secrets[step["secret"]]:
                raise SigningError(f"secret {step['secret']} has no value")
            canonical = _render(step["template"], current, variables)
            mac = hmac.new(secrets[step["secret"]].encode(), canonical.encode(),
                           HMAC_ALGORITHMS[step["algorithm"]]).digest()
            encoding = step.get("encoding", "hex")
            value = (mac.hex() if encoding == "hex" else base64.b64encode(mac).decode()
                     if encoding == "base64" else _b64url(mac))
            info["canonical"] = canonical[:4000]
        elif kind == "jwt":
            if step["secret"] not in secrets or not secrets[step["secret"]]:
                raise SigningError(f"secret {step['secret']} has no value")
            claims: dict = {}
            source = step.get("source_header")
            if source:
                existing = current.header(source)
                prefix = step.get("prefix", "")
                if prefix and existing.startswith(prefix):
                    existing = existing[len(prefix):]
                existing = existing.strip()
                if not existing:
                    raise SigningError(f"no token in {source} to re-sign")
                try:
                    claims = json.loads(_b64url_decode(existing.split(".")[1]))
                except (IndexError, ValueError) as exc:
                    raise SigningError(f"the token in {source} is not a JWT") from exc
                if not isinstance(claims, dict):
                    raise SigningError("the token's payload is not an object")
            for key, raw in (step.get("claims") or {}).items():
                claims[key] = _claim_value(raw, now, current, variables)
            value = jwt_sign({"alg": step["algorithm"], "typ": "JWT"}, claims,
                             secrets[step["secret"]], step["algorithm"])
            info["claims"] = sorted(claims)
        else:  # set_header
            value = _render(step["value"], current, variables)
        if step.get("var"):
            variables[step["var"]] = value
        if step.get("header"):
            header_value = step.get("prefix", "") + value if kind in ("hmac", "jwt") else value
            headers = _set_header(headers, step["header"], header_value)
            trace["headers_set"].append(step["header"])
        info["output"] = value if kind != "jwt" else value[:2000]
        trace["steps"].append(info)
    trace["variables"] = dict(variables)
    return Message(message.method, message.url, headers, message.body, message.status), trace
