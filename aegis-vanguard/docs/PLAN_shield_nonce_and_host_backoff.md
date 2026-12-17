# Plan: injection-shield nonce + per-host backoff

**Status:** sections 1 and 2 and the follow-up below are implemented. Not
done: the open decision in section 1 (fence all output) and the "Later" items.

Scope: two small fixes that came out of the ARTEX comparison for David (the
injection lane). They improve evidence quality and client safety. No change to
which classes are hunted or how.

## 1. Injection shield: random tag on every call

**Today** (`agent/injection_shield.py`)

- `fence()` wraps output in a fixed `<untrusted_data>` … `</untrusted_data>`.
- It escapes the exact closing tag, but not case or whitespace variants
  (`</UNTRUSTED_DATA>`, `</untrusted_data >`, `< /untrusted_data>`). A target
  can echo one of those back and place text outside the apparent fence.
- `distiller.py:501/545` only fences when the regex scanner detects an
  injection. Output with an injection the regex misses goes through unfenced.

**Change**

1. Generate `secrets.token_hex(6)` on each call. The tags become
   `<untrusted_data_{nonce}>` / `</untrusted_data_{nonce}>`, and the header says
   that only that exact closing tag ends the data.
2. Defense in depth: escape every case-insensitive `<\s*/\s*untrusted_data[^>]*>`
   in the content, not just the literal tag.
3. Update `tests/test_injection_shield.py` (lines 46–57, 82). Assert the
   `<untrusted_data_` prefix and exactly one matching close. Add cases for the
   variant tags and for two calls producing different nonces.

**Open decision (separate PR):** fence all non-JSON target-controlled output,
not only what the regex flags. This costs some tokens and changes the distiller's
"clean passthrough" behaviour (`test_distiller_clean_passthrough_unaffected`).
JSON output must stay parseable, so it would need field-level wrapping rather
than wrapping the whole blob.

**Effort:** about half a day including tests.

## 2. Per-host governor: pacing, in-flight cap, 429/503 backoff

**Today**

- `agent/request_ledger.py:172` labels 429 as `rate_limited` but does nothing
  else.
- Phase 2 runs every hunter at once (`parallel_subagents.py:162`) with no shared
  per-host limit. Several hunters can hit one host together, trip its rate
  limiter, and then treat 429 pages as app behaviour. Time-based blind SQLi
  verdicts are unreliable against a throttled host.

**Change**

1. **New module `agent/host_governor.py`**: a
   process-wide, thread-safe governor keyed by `host[:port]`.
   - Minimum gap plus jitter between request starts to the same host
   - Per-host in-flight semaphore
   - Cooldown shared by all hunters after 429/503. It honours `Retry-After`
     (seconds or HTTP date, capped), otherwise backs off exponentially, and
     relaxes after successful responses.
   - Profiles set by `AEGIS_NOISE_PROFILE`:

     | profile | gap | jitter | in-flight | backoff base / cap | retries |
     |---|---|---|---|---|---|
     | quiet | 1.0s | 0.5s | 1 | 5s / 120s | 2 |
     | balanced (default) | 0.2s | 0.1s | 4 | 2s / 60s | 2 |
     | aggressive | 0 | 0 | 16 | 1s / 30s | 1 |

2. **Wire into `scanners.run_send_http_request` (line 3717)**, the shared path
   for David's SQLi/XSS probes (`_http_probe`):
   - Move the curl and httpx send logic into one inner `_send_once()`.
   - Wrap each attempt in `governor.slot(url)`. Start `elapsed_ms` after the slot
     is granted, so waiting time never shows up as SQL time-delay.
   - After each attempt, pull status and `Retry-After` (from curl `raw_headers`
     or httpx headers) and call `governor.report()`.
   - Retry rule: retry 429 for any method, since the server refused the request.
     Retry 503 only for GET, HEAD and OPTIONS, since a POST may have been
     processed. Stop after `profile.max_retries`.
   - Add `throttled: true`, `throttle_retries`, `backoff_s` to the result, and
     record them in the request ledger, so Solomon and `/triage` can treat a
     throttled response as inconclusive rather than "not vulnerable".
3. **Turn the David hint into an instruction:** when `adaptive_hints` sees
   `rate_limited`, tell the hunter to stop time-based checks on that host until
   the cooldown ends, instead of retrying them.
4. **Tests** (`tests/test_host_governor.py`): use a fake clock and fake sleep,
   and cover pacing, in-flight limits, `Retry-After` in both forms, the backoff
   cap, decay after success, no retry on POST + 503, and `elapsed_ms` leaving
   out wait time.

**Follow-up (done):**

- Target-facing `httpx.Client` uses in `scanners.py` go through
  `governed_httpx_client()`, an `httpx.Client` subclass that overrides
  `send()`. A custom transport would be skipped for requests routed through
  proxies taken from the environment. Pacing and cooldown apply; no extra
  retries. The subdomain-takeover `urlopen` takes a governor slot.
- Not governed on purpose: WhoisXML (`run_reverse_whois_search`) and other
  non-target services (Prowl, ASM bridge, CVE intel, OOB, tracing).
- `run_race_condition_test` keeps its burst concurrent (no pacing). It waits
  out an active cooldown first, reports 429/503s back, and judges the race only
  on responses the app processed. A 200/429 mix used to be reported as a race.
- External tools get rate/thread flags from the profile (`tool_rate_flags`),
  checked against each tool's source:

  | tool | quiet | balanced | aggressive |
  |---|---|---|---|
  | nuclei, katana | `-rl 5 -c 2` | `-rl 50 -c 10` | caller/tool default |
  | httpx | `-rl 5 -t 2` | `-rl 50 -t 10` | default |
  | ffuf | `-rate 5 -t 2` | `-rate 50 -t 10` | default |
  | sqlmap | `--delay=0.2 --threads=2` | `--delay=0.02`, threads ≤ caller's 2 | default |
  | arjun | `-d 0.2 -t 2` | `-d 0.02 -t 10` | default |
  | nikto | `-Pause 0.2` | `-Pause 0.02` | default |
  | wpscan | `--throttle 200` (1 thread) | `--max-threads 10` | default |

  The profile only ever lowers a caller's value (nuclei's 150 rps becomes 50
  under balanced). Before a single-target tool starts, it waits out any active
  cooldown on that host. The tools' own requests are not counted by the
  in-process governor.
- Not covered: nmap, naabu (network scans with their own timing settings),
  whatweb, wafw00f, testssl (few requests).

**Effort:** about 1 day including tests.

## Later (from the ARTEX comparison, not in this plan)

1. Event-driven planner: queue small per-endpoint David tasks as new surfaces
   are found, instead of one 50-turn sweep.
2. Token and turn budgets per task and per hunter, plus an anti-polling guard
   (pause when the same read-only call repeats 3×).
3. Retester: re-run a confirmed finding after a fix and record "reproducible",
   "fixed" or "can't confirm", keeping the original evidence.
4. Tie each finding to its `request_ledger` entries and check that evidence
   quotes match the decoded response body.
5. Fall back to another model provider when the current one is overloaded.

## Order

1. Shield nonce (small, removes a known weakness)
2. Governor + `run_send_http_request` wiring
3. Remaining Python HTTP call sites and external tool rate flags
4. The "Later" items, starting with the planner
