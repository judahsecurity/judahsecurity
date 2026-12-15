# Parity batch F8: rewrite rules and tamper hooks on sandbox traffic

Rows updated: **T9, T10**. ARTEX was read for behaviour only (its capture
proxy runs the rewrite rules and then the tampering hooks on every proxied
flow, in the request hook and again on the response). No code, prompts or
text were copied.

## The gap

Rewrite rules (T9) and signing hooks (T10) ran only in the backend's own
assessment transport. Sandboxed tools (probe scripts, shells, the sandbox
browser, custom tools) leave through the probe-egress relay, which before
this batch received only header-only request rules and the identification
headers. Body, query, path, method and status rewrites, response rules,
header/body matchers and every signing hook were skipped for that traffic.

## Flags

| Setting | Default | Effect |
|---|---|---|
| `AGENT_SANDBOX_TRAFFIC_RULES` | `True` | Each sandbox job (and PTY shell) carries the organization's and session's enabled rewrite rules and signing hooks; the relay applies them. Off: the pre-f8 header-only rules and identification only |

Why on by default: this matches ARTEX, whose proxy applies the rules to all
proxied tool traffic. An operator gets no rule and no hook until they write
and enable one, so the flag changes nothing by itself; once they do, the
expectation is that it applies to everything the agent sends, whichever
tool sends it. `AGENT_TRAFFIC_SHAPING=false` still turns all shaping off.
(ARTEX keeps its script-VM tampering hooks behind an opt-in switch; Prowl's
hooks are a declarative DSL with no code execution, already opt-in per hook,
so they follow the same flag as the rules.)

Relay image: `regex==2026.12.2` is now installed in the probe-egress stage
(the backend's pin), so operator regexes run with the same time budget as in
the backend. Without the module the relay falls back to the backend's static
nested-quantifier refusal.

## What shipped

### 1. One evaluator, shared like `never_list.py`

- `backend/app/services/agent/traffic_rules_core.py`: rule validation,
  matching and application, the signing steps, `run_hooks`, and the wire
  format. `rewrite_rules.py` and `signing_hooks.py` are now thin wrappers
  (per-rule stats, key-ring fingerprint) over it; the backend transport uses
  `run_hooks` too. Behaviour is unchanged except that a matcher regex that
  times out is now reported as the rule's last error (it was silent).
- `backend/probe_sandbox/traffic_rules_core.py` and
  `backend/probe_sandbox/safe_regex.py` are byte copies, loaded by path by
  `egress.py` (`python -I`, no backend code in the image).
  `test_f8_sandbox_rules.py` fails when a copy differs, and checks that the
  relay loads them without any `app` package.

### 2. Delivery: versioned, size-capped, validated

`traffic_shaping.sandbox_spec(hosts, job_id)` builds a version 2 spec:
`{"version": 2, "rules": [...], "hooks": [...], "sealed": "...",
user_agent, header_name, header_value, default_user_agents}`. It travels in
the existing job payload (`POST /run`, `POST /shell/open`); the relay fetches
nothing.

- Caps: 200 rules, 50 hooks, 96 KiB serialized. A larger set is not sent
  (warning logged; identification still is) rather than sent in part. The
  relay's request-size limits grew by the same 96 KiB.
- The relay re-validates every rule and hook with the same validators the
  API used when they were saved. A rule with a protected header (Host,
  Content-Length, Proxy-*...), an unknown action or a bad regex is dropped
  and named in the job's `shaping.dropped` (ids and reasons only).
- An unknown version is ignored (identification only); a pre-f8 spec
  (no version) keeps the old header-only path, so old and new backends and
  relays interoperate.

### 3. Secrets

Hook secrets, the values of `sensitive` rule actions and the trace
fingerprint key are sealed with AES-GCM under a key derived from the relay
bearer token (`AGENT_PROBE_RUNNER_TOKEN` = `PROBE_RELAY_TOKEN`), with the job
id as associated data. Only that relay can open them, only for that job. The
relay keeps them in memory for the job's lifetime and clears them when the
job ends, the shell closes, or the kill switch revokes the job.

They are never logged and never recorded: signature/token headers a hook set
are recorded as `[redacted]` (request record and WebSocket record), and any
secret value anywhere in a recorded exchange, a log line, a rule error or a
signing error is replaced by `[secret]`. The backend's evidence redaction
still runs on top. A key the relay cannot open (wrong job, wrong token) means
the hook has no secret: a fail-closed hook then refuses the request (403,
never sent), a fail-open one sends it unsigned and records the error.

### 4. Application in the relay

For every admitted request (plain proxy, CONNECT with TLS interception, and
the WebSocket upgrade request; never frames), after the relay's scope,
never-list and method-policy checks of the original target and after pacing:

1. request rules (priority, then id), each seeing the previous one's output;
2. engagement identification (User-Agent, identification header);
3. signing hooks last, so the signature covers the final request.

Then the response rules on the response before the client sees it (decoded
from gzip/deflate when a body rule needs the body, re-framed with a
Content-Length). A 101 WebSocket answer is not rewritten.

Destination safety: a rule cannot change scheme, host or port (the evaluator
refuses it, protected headers cannot be set) and the relay re-checks every
rewritten request: same scheme/host/port, host in scope, not a metadata name
or never-list literal, IP literal only with an exact scope entry, the method
policy on the new method and path, a WebSocket upgrade stays a GET. A rule
that fails a check, errors, or whose regex times out (0.25 s per search,
0.5 s per substitution, bounded subjects) is skipped: the request goes out as
the previous rule left it, the relay logs `rule <id>: <reason>` and returns it
in `shaping_errors`, and the backend stores it as the rule's last error
(prefixed `sandbox:`).

### 5. Provenance

Relay exchanges carry `rewritten_by` (request and response rules),
`rewrite_trace` (digests; sensitive values fingerprinted with the backend's
key, so traces compare), `signed_by` (`{hook, version}`) and
`signing_errors`. `_record_probe_exchanges` and the WebSocket evidence path
keep them, so the traffic list's "rewritten" filter and the detail view work
for sandbox traffic as for backend traffic. Relay rule hits count in the
rules' hit stats.

### 6. Dry run and status

- `POST /agent/traffic-rules/test` returns `sandbox: {applies, reason}`;
  `POST /agent/signing-hooks/preview` likewise for hooks;
  `GET /agent/sessions/{sid}/noise` reports `shaping.sandbox_rules`.
- The settings page shows the line under the rule test and the hook preview
  (two English keys appended to `en.json`).

## Tests

`backend/tests/test_f8_sandbox_rules.py` (20 tests) starts the relay's proxy
against upstream servers on 127.0.0.1 (plain and TLS) and shows: a header
rewrite (and a response rewrite) on the plain and TLS-intercepted paths;
body, query and path rewrites with correct framing; a Host/URL/Proxy-* rewrite
toward 169.254.169.254 dropped and the request reaching only the original
host; the rewritten-request guard refusing other hosts, ports, schemes,
metadata literals, out-of-scope hosts and policy-forbidden writes; `(a+)+$`
and `(a|aa)+$` leaving the request unchanged within the time budget, logged
and reported; an HMAC hook producing the right signature upstream while the
key appears in no recorded exchange, log entry or log line; fail-closed and
fail-open hooks without their key; a WebSocket upgrade request rewritten and
signed; the pre-f8 spec still working; plus the byte-copy drift checks, wire
sealing and size caps, flag behaviour, provenance into evidence and the
endpoint fields.

## Left out

- WebSocket frames, raw TCP (SOCKS) streams and UDP are not rewritten (as
  asked; frames are recorded unchanged).
- Bodies larger than 1 MiB, compressed request bodies and streaming
  responses are not body-rewritten (header actions still apply), as in the
  backend transport.
- The backend transport records signature headers through its generic
  key-name redaction; only the relay replaces hook-set headers by
  `[redacted]` unconditionally. Aligning the backend to that is a small
  follow-up.
- The DNS pins of scope-request approvals (backend transport, P11) are not
  shipped to the relay; the relay resolves and checks addresses itself.
- An over-size rule set is not sent at all (no partial set); the operator
  sees no per-job warning in the UI yet, only the backend log.
