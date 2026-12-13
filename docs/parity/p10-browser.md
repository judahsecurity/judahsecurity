# P10: shared browser with live view and take-over

Rows: T42, P50, and the `ask_operator` integration with a browser hold.

## What shipped

All of it sits behind `AGENT_SHARED_BROWSER`, which is **off** by default.
With the flag off, `execute_browser` behaves exactly as before: a fresh
private Chromium per call. The capture extension stays as the way to hand a
login over when the flag is off.

### Per-session shared context (`services/agent/shared_browser.py`)

- With the flag on, every `execute_browser` call from an agent session runs in
  one persistent Playwright context for that session. Session cookies and the
  open page carry over between calls, so the operator and the agent work in
  the same tab.
  - The context is created with `launch_persistent_context`.
  - Its profile lives in `<AGENT_SHARED_BROWSER_DATA_DIR>/<session>-<random>`,
    mode 0700.
  - The profile directory is deleted when the browser closes: on conversation
    delete, on idle reaping (`AGENT_SHARED_BROWSER_IDLE_CLOSE_SECONDS`, only
    when no lock is held and nobody is watching), or on shutdown.
- Calls that bypass the shared context:
  - Bounded pilots keep a private browser.
  - Calls without an agent session id keep a private browser.
  - When the per-process cap (`AGENT_SHARED_BROWSER_MAX_SESSIONS`) is reached,
    the call falls back to a private browser.
- Scope gating is unchanged and is applied to the shared context on every
  call:
  - Each call clears the previous call's routes and listeners, then runs the
    same `configure_browser_origin`: exact origin, allowed methods, approved
    POST/DELETE paths, the request budget and the WebSocket route.
  - The action chain was moved into `_run_action_chain` in
    `browser_automation_service.py`, which both modes share.
  - In shared mode every call is pinned to one origin: its scoped
    `allowed_origin`, or else the first action URL. A call with no URL is
    refused.
- Identities never share cookies. An explicit auth hand-off (`cookies` or
  `storage_state`), or a different `identity` than the last call, starts
  from an empty cookie jar.
- The check_xss dialog handler is now removed after use. On a long-lived page
  it would otherwise pile up.
- No anti-bot stealth flags are set. The shared context does not rewrite the
  user agent.

### Live view

- The view is a CDP `Page.startScreencast` (JPEG, quality 60, max 1280×720).
- The screencast starts with the first viewer and stops with the last one.
- Every frame is acked. Frames are dropped above `AGENT_SHARED_BROWSER_MAX_FPS`
  (default 4, capped at 10) or above 600 KB.
- Each viewer has a 3-slot queue. When it is full, the oldest frame is
  dropped, so a slow client never backs up the browser.
- The viewer count is shown, and capped by `AGENT_SHARED_BROWSER_MAX_VIEWERS`.

### Take-over and hand-back

- There is one operator lock per session.
- While the lock is held:
  - Agent `execute_browser` calls that act on the page are refused with
    `error=shared_browser_operator_hold` and a message saying what still works.
  - Calls made only of read-only actions (`get_source`, `get_cookies`,
    `screenshot`, `wait`, with no URL) still run. They do not touch routing or
    cookies.
  - A take-over during an agent call stops that call before its next action
    (`operator_took_over: true`).
- While an operator holds the lock, a route on the context allows only the
  origins this session's agent calls were scoped to, and never DELETE. Clicks
  cannot leave scope.
- Operator input is relayed through the CDP Input domain:
  - mouse down, up, move, click and wheel;
  - key press, down and up (special keys get virtual key codes);
  - `Input.insertText`.
- Input checks:
  - Coordinates are clamped to the viewport.
  - Input is validated and rate-limited with a token bucket (40/s, burst 80)
    → 429.
  - Only the lock holder may send input (423 for anyone else).
- Operator navigation:
  - Only to origins already in the session's browser scope (otherwise 403).
  - No embedded credentials and no non-HTTP schemes (otherwise 422).
  - The tool guard is checked.
  - At most one navigation every 1.5 s.
- Hand-back:
  - Releases the lock.
  - Clears a pending challenge.
  - Answers every waiting specialist question that carries `browser_hold`,
    including the operator's optional note.
  - An admin can force-release another operator's lock.
- An idle lock expires after `AGENT_SHARED_BROWSER_LOCK_TIMEOUT_SECONDS`
  (default 900). Each operator input or navigation refreshes it.
- Take-over, hand-back, expiry, operator navigation and challenge detection
  go to:
  - the session's active run ledger (`tool_name=shared_browser`,
    `phase=operator`), which is the run timeline in the UI;
  - an in-memory history shown in the Browser tab;
  - the run WebSocket, as `{"type": "shared_browser", ...}`.
- Take-over, hand-back and expiry are also written to `platform_audit`
  (`agent.browser_takeover`, `agent.browser_handback`,
  `agent.browser_lock_expired`).

### Human-verification hand-off

- After each acting call, `detect_challenge` inspects the final page. It
  reuses `login_page_analysis` (CAPTCHA providers, MFA forms) and adds two
  more checks:
  - anti-bot interstitial markers: Cloudflare, PerimeterX, DataDome, Imperva
    and AWS WAF;
  - a verification path or "enter the code" text on a page with inputs.
- When a challenge is found:
  - The call returns `error=human_verification_required` with a
    `human_verification` block.
  - Later acting calls are refused with a message: do not bypass it; call
    `ask_operator` (specialist) or `ask_user` (commander) to ask for a
    take-over.
- A plain username/password form is not treated as a challenge, because the
  agent logs in with saved identities.
- A specialist `ask_operator` question asked while a challenge is pending, or
  while an operator holds the browser, gets a `browser_hold` field:
  - The Control tab shows **Take over** on it.
  - The wait becomes at least the lock timeout.
  - The wait continues while the operator holds the lock, and ends when the
    lock is handed back or expires.

### Security

- The server owns the browser. Playwright drives Chromium over its pipe, so no
  remote-debugging port is bound.
- The CDP session lives only in the server process. It is never passed to a
  tool, the shell or the model.
- Operator navigation is scope-checked, and operator traffic is limited to the
  session's origins by the context route.
- Inputs are rate-limited.
- The stream needs an analyst-or-better access token:
  - It is sent in the first WebSocket message, never in the URL.
  - The user must be active and must not have a pending password change.
  - The conversation's organization must match the user's.
  - The shared browser's own organization must match too.
- Every REST route is tenant-checked with `_require_session_org`, and the
  session's organization is checked again.

## Flags (`core/config.py`)

| Flag | Default | Why |
| --- | --- | --- |
| `AGENT_SHARED_BROWSER` | **off** | Changes how every agent browser call runs (persistent state, refusals during holds and challenges). |
| `AGENT_SHARED_BROWSER_LOCK_TIMEOUT_SECONDS` | 900 | Idle operator lock and browser-hold question floor. |
| `AGENT_SHARED_BROWSER_DATA_DIR` | `/app/data/browser-profiles` | |
| `AGENT_SHARED_BROWSER_MAX_SESSIONS` | 6 | Shared browsers per process; beyond it, calls use a private browser. |
| `AGENT_SHARED_BROWSER_MAX_FPS` | 4 | Capped at 10. |
| `AGENT_SHARED_BROWSER_MAX_VIEWERS` | 5 | |
| `AGENT_SHARED_BROWSER_IDLE_CLOSE_SECONDS` | 3600 | |

## API (`api/routes/agent_shared_browser.py`)

Routes under `/api/v1/agent/sessions/{session_id}`:

- `GET /browser` (viewer): state, including lock, challenge, viewers, allowed
  origins, URL and history.
- `POST /browser/takeover` (analyst).
- `POST /browser/handback` (analyst) with body `{note?, force?}`. `force`
  needs an admin.
- `POST /browser/navigate` (analyst, lock holder) with body `{url}`.
- `POST /browser/input` (analyst, lock holder) with body `{event}`.

The live stream is `WS /api/v1/agent/ws/browser/{session_id}`. It sits under
`/agent/ws/` so the production nginx upgrade location covers it.

- The client's first message is `{type: "init", token}`.
- The server sends `ready`, `frame` (base64 JPEG with width and height),
  `state`, `error` and `closed`.
- The client may send `input`, `ping` and `state`.

## Frontend

- `components/agent/BrowserPanel.tsx` is a new **Browser** tab in the agent
  run panel. It has:
  - a live `<img>` view and the current URL;
  - Take over and Hand back buttons, with a lock badge (you or another
    holder) and the time left before expiry;
  - a viewer count and a challenge banner with Take over;
  - for the holder: a scoped navigation box and a hand-back note;
  - the control history.
- While you hold the lock, mouse, wheel, keys and paste on the view are
  captured and sent over the stream socket, with REST as the fallback.
- `RunControlPanel` shows **Take over** on a specialist question that has
  `browser_hold`. The button opens the Browser tab and takes the lock.
- The agent page switches to the Browser tab when the run reports a
  human-verification step.

## Tests

`backend/tests/test_shared_browser_takeover.py` (20 tests, with Playwright and CDP
faked) covers:

- the persistent context and profile cleanup, and cookie isolation between
  identities;
- lock semantics: refusal, read-only allowance, other user and other tenant,
  forced hand-back, idle expiry, input keeping the lock alive, and a
  mid-call take-over;
- operator navigation scope and the operator route;
- input relay and rate limits, and screencast caps and viewers;
- challenge detection and hand-off, including the `ask_operator` browser hold
  answered on hand-back and kept alive while the lock is held;
- the `execute_browser_actions` wiring;
- the stream's tenant and role checks, and the REST routes.

There is also an opt-in real Chromium test, enabled with
`SHARED_BROWSER_CHROMIUM_IT=1`.

## Deliberately left out

- **State is per process.** The lock, viewers and challenge live in memory,
  like the specialist registry from P5. On a multi-worker deployment, the
  stream and the control calls must reach the worker that runs the session.
- **Only `execute_browser` uses the shared context.** These keep their own
  short-lived contexts, are not refused during a hold, and are not
  challenge-checked:
  - `execute_deep_crawl` and `execute_interceptor`;
  - `sandbox_browser`;
  - the scoped-assessment probes in `scoped_assessment/browser.py`.
- **Commander `ask_user` is not auto-answered on hand-back.** It keeps its
  pause-and-answer flow. The Browser tab's challenge banner offers Take over
  for it.
- **Operators can only open an existing browser.** Take-over needs a browser
  the agent has already opened and scoped. Operators cannot start one or
  widen its origins.
- **The live view is a single tab.** It follows the session's main page;
  popups opened by the page are not shown.
- **No clipboard read-back or file upload/download through the view.**
- **The detection heuristics are best-effort.** A challenge they miss leaves
  the agent to notice it from page content. The operator can take over at
  any time.
