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

f8: the implementation lives in ``traffic_rules_core.py``, shared byte for
byte with the probe sandbox's egress relay, which signs sandboxed tools'
requests with the same hooks.
"""

from __future__ import annotations

from app.services.agent.traffic_rules_core import (  # noqa: F401 - the public API
    FAIL_MODES, HMAC_ALGORITHMS, JWT_ALGORITHMS, MAX_SECRET, MAX_STEPS, MAX_TEMPLATE,
    STEP_TYPES, SigningError, SigningRefused, _render, jwt_sign, run_hooks, run_steps,
    validate_secrets, validate_spec,
)
