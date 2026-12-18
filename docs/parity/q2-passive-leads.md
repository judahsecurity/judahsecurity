# Phase q2: passive leads, late OOB callbacks, planner perception

Rows: T75, T76, T77 (new), E89, E90 (new), E75 (reworked).

ARTEX (`traffic/signals.go`, `traffic/access_gaps.go`, `server/dnslog_oob.go`,
`agent/chain_perceptor.go`, `skills/ai-app-security`, commits 665f2e38,
9ffec0b8, 2afa6b3c, 4e0452a9, 984b46e7) was used for behaviour only, through
the audit notes. No code, prompt text, skill text or detection list was
copied; every list and text here is Prowl's own.

Tests: `backend/tests/test_q2_passive_leads.py`,
`backend/tests/test_q2_oob_late.py`, `backend/tests/test_q2_planner_blocks.py`
(plus updated assertions in `test_f6_oob_enrichment.py`,
`test_interactsh_proof.py` and `test_g1_traffic_analyzers.py`).

## Record-time traffic facts (`traffic_meta.py`)

The evidence store redacts Cookie, Set-Cookie and Authorization before it
keeps an exchange. `EvidenceStore.record` now adds a `traffic_meta` field to
each `http_exchange`, computed from the unredacted payload just before
redaction. It holds no values, only:

- keyed hashes (HMAC with the session fingerprint key, 10 hex) of
  session-like credentials: cookies, the Authorization header, API key
  headers, a JWT subject, and the account name posted to a login form;
- Set-Cookie names and flags (Secure, HttpOnly, SameSite, cleared);
- JWT header facts: alg, kid/jku/x5u/jwk present, unsigned, signed with a
  short list of placeholder secrets, no `exp`;
- the kinds of secret-shaped strings in the response body
  (`content_shield.redact_sensitive` counts).

Analytics, preference and anti-CSRF cookies are never treated as session
cookies.

## T75 Passive signal analyzer (`passive_signals.py`)

`detect(row, record)` checks one recorded exchange for:

- reflected parameters in HTML, with their context and any unescaped
  meta characters;
- SQL, template-engine and stack-trace error text (own lists, by engine);
- served source maps, and source maps referenced by scripts;
- CORS that reflects a foreign Origin (or `null`) with credentials;
- JWTs that are unsigned (high when a request carrying one got 2xx),
  placeholder-signed, carry key URL headers, or have no expiry;
- session cookies set without HttpOnly, Secure or SameSite;
- secret-shaped values in 2xx bodies (kind only, redacted).

Each lead gets a canonical class through `coverage_classes`
(`reflected_xss`, `sqli`, `ssti`, `cors`, `jwt`, `js_secret_review`,
`surface_review`, `authz`).

`LeadBook` is the per-run store. It is keyed by (organization, agent
session), checks the evidence namespace, and is dropped on session purge.
It has these limits:

| Limit | Value |
|---|---|
| Index rows looked at per refresh | 2000 |
| New exchanges read per refresh (the rest wait) | 400 |
| Leads kept (the rest are counted) | 200 |
| Exchange summaries kept for the actor model | 2000 |

One lead is kept per (kind, host, method, route template, parameter or
name). Repeats only raise its count.

Planner input:

- **Hunt planner.** Each round gets a page of at most 10 unshown leads,
  highest severity first, with a count of the rest. The block is framed by
  the round's `DataEnvelope` and capped at 2400 bytes. Each lead also
  becomes an inferred fact (`source=passive_lead`) so tasks can cite it. A
  page is marked shown only when that round produced a plan. A failed
  planner round offers the same page again.
- **Commander turn.** The same block, marked shown when it is rendered.
- **Scope.** Leads on hosts outside the run's assessment scope are never
  paged; they are counted in `out_of_scope`.
- **Hypotheses.** `sync_engagement_brain` seeds up to 24 open hypotheses
  (`passive-<lead id>`, source `runtime`) from high and medium leads. The
  specialist is picked from the canonical class, and the test text says the
  recorded exchange is a lead, not proof.

Leads are never evidence. Facts made from them are `inferred`, and the
finding gate still needs the run's own proof.

Flag: `AGENT_PASSIVE_LEADS`, **on** (bounded, read-only, no traffic).

## T76 Passive access gaps (`access_gaps.py`)

The actor model works through the book's exchange summaries in time order:

- A registered identity label wins.
- A JWT `sub` is one actor, whatever token carries it.
- A successful login binds the cookies it sets to the hashed account name.
- A Set-Cookie answered to an actor's request renews that actor, so a
  renewed cookie stays the same actor.
- A logout unbinds the cookies it was sent with.
- Other credentials make a session actor; no credentials means anonymous.

With at least two actors, the model produces two kinds of lead:

- `access_refused_only`: one actor was refused (401, 403, or a redirect to a
  login page) and nobody else requested the route.
- `access_single_actor`: an object route reached with 2xx by one signed-in
  actor only.

At most 30 gap leads are kept. Actors are shown as `anonymous`, a registered
label or `actor-N`; account names never appear. Open identity-matrix cells
on the same host, method and route template get `priority_rank=0` and
`passive_access_gap=<kind>` (at most 100 per pass).

Flag: `AGENT_PASSIVE_ACCESS_GAPS`, **on**.

## T77 Late OOB callbacks (`oob_late.py`)

This only applies when the run already holds the OOB grant
(`_oob_callbacks_allowed`, from `AGENT_ALLOW_OOB_CALLBACKS` or the
operator's policy). The grant is unchanged and is not part of the ARTEX
profile.

`run_callback_workflow` now plants `<fresh 12-char token>.<run session
domain>` on one Interactsh session per run, bound to
`<org>:<session>`. It records an `oob_register` record per probe
(`run_session`, `fresh_canary`). The token maps to the probe: URL, method,
placement, field, hypothesis, plant and register ids. The in-window polls
work as before.

A background task on the run's loop then keeps polling with backoff, from
5 s up to 60 s, for at most `AGENT_OOB_LATE_MAX_SECONDS` (14400 s). It stops
at whichever comes first:

- `action_ledger.finish_run`;
- an operator stop;
- the lifetime cap;
- a dead session;
- a session purge.

When it stops, it stops the Interactsh session too.

Each attributed callback becomes an `oob_poll` record of the run's store,
carrying the probe's hypothesis and cell. A callback that arrives after the
probe returned is a late callback. It:

- adds a live-hunt lead with the proof ids, which wakes a running hunt
  through the existing `LeadInbox` listeners (`LeadInbox.add_external`);
- adds a note to the commander's next turn, framed as data.

`proof_policy`'s `oob_callback` check also accepts the token in the
interaction's `full_id`, so a late poll is valid proof.

Unattributed callbacks are counted, never attributed. The limits are 32
watched runs per process, 200 tokens per run, 20 pending notes and 10
interactions per record.

The run session is not used in these cases, which keep a per-probe
session:

- verifier runs (all their evidence must carry the verifier run);
- `keep_session`;
- explicit server or token arguments.

Flag: `AGENT_OOB_LATE_CALLBACKS`, **on**. It does nothing without the
grant; with it, probes share one owner-bound session.

## E89 Chain perceptor (`chain_perceptor.py`)

From proven hypotheses and confirmed candidates (and credentials' `valid_on`
hosts), the perceptor groups `capability_primitives` per host. A file read
on one host and an admin panel on another no longer combine.

It lists complete chains and one-step-away chains: up to 6 of each. A
pattern is skipped when a `primitive_chain:<id>` hypothesis already exists
for that host, or for no host. The block goes to the commander turn and the
hunt planner, never to specialists.

Two patterns were added: `upload_to_exec` (needs the upload_exec grant for
execution, otherwise only an inert-marker render check) and `prompt_to_oob`
(needs the OOB grant).

Flag: `AGENT_PLANNER_CHAIN_LEADS`, **on**.

## E90 Stagnation pivot warning (`stagnation.py`)

The warning is planner-only:

- **Hunt.** Finished intents in order. A gain is a positive observed fact
  with evidence, or a new candidate (`report.new_candidates`).
- **Commander.** Task-graph attempts per host and per specialist are
  compared with a baseline that resets whenever the host's proven
  hypotheses, candidates or closed coverage cells change.

It fires for:

- a host with `AGENT_STAGNATION_HOST_ATTEMPTS` (6) attempts and no gain;
- a direction (specialist on host) tried 3 times since the host's last gain.

The warning is advice and never stops, cancels or ends anything. At most 6
lines are shown, framed as data.

Flag: `AGENT_STAGNATION_WARNING`, **on**.

## E75 AI app security skill

Section 5 of `skill_packs/ai_app_security/SKILL.md` was rewritten: "Is the
refusal enforced on the server?". Before recording a refusal, run a small
bounded set of checks:

- the direct API, MCP or GraphQL route to the same action;
- variant endpoints;
- the request without the UI's client-side checks;
- other actors;
- indirect channels.

Then record a negative scoped to exactly what was tried, with the untested
dimensions. Rewording one prompt is not one of the checks. The
`agent_tools` lane pointer says the same.

## Bugs found and fixed on the way

1. **Interactsh sessions were shared across tenants.** `ensure_session`
   reused any live session in the process, so org B's run could be handed
   org A's collaborator. `poll`, `list` and `stop` accepted any session id,
   so the callbacks of another org's targets could be read. Sessions now
   carry an owner (`<org>:<session>` from the agent context, or passed
   explicitly over the RPC). Only that owner can reuse, poll, list or stop
   one; a foreign id reads as unknown. The owner is persisted and recovered.
2. **One tenant could take every collaborator slot.** The 16-slot client
   pool had no per-owner limit. Each owner may now hold 4 sessions.
3. **OOB was provisioned without the grant.** `generate_injection_payloads`
   called `ensure_session` whatever the run's OOB grant was. It now passes
   `allow_oob`; without the grant the placeholders stay unfilled and a note
   says why.
4. **A failed poll leaked the session.** In `run_callback_workflow` a poll
   failure or cancellation left the client running until the one-hour
   reaper. It is now stopped in `finally`.
5. **Model-written planner rows were not framed.** The commander's engine
   memory block put planning-checkpoint reasons and capability-ledger rows,
   which can quote target text, into the planner input without the
   untrusted-data envelope. The rows are now framed; the headings stay.
6. **The live-hunt parameter memory grew without bound.**
   `LeadInbox._params` grew with every route template seen. It is now
   capped at 2000 templates and 64 names each.

## Left out

- The commander marks a passive page shown when it renders it, not after
  the model's turn succeeds (the hunt planner does wait for success).
- The actor model does not detect login pages by their content, only by
  their route and a redirect to them. It does not detect OAuth code
  exchanges as logins unless they hit a login-shaped path.
- Late callbacks are not attributed to probes that used a per-probe
  session: verifier runs, `keep_session`, and explicit server or token.
- There is no UI for passive leads. They reach the planner only.
