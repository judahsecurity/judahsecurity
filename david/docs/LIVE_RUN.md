# First live run: checklist

Everything here has passed tests with scripted models and local targets. This
list is what to prepare and look at when David runs with a real model against a
real, authorized target.

## 1. Before

- [ ] **Authorization.** Written permission for the target, its scope and the
      time. Gin & Juice Shop (`ginandjuice.shop`) is a public practice target and
      the scorecard's reference.
- [ ] **Model.** `ANTHROPIC_API_KEY` in `.env`. Optional spare:
      `DAVID_FALLBACK_MODELS=openai:MODEL` with `OPENAI_API_KEY`, or
      `ollama:MODEL` (start Ollama with `OLLAMA_CONTEXT_LENGTH=65536` or more).
- [ ] **Service.** `DAVID_SERVICE_URL`, `DAVID_SERVICE_TOKEN`, and
      `mkdir -p data/david-runs && sudo chown 10001 data/david-runs`.
- [ ] **Sandbox.** `AGENT_PROBE_RUNNER_TOKEN` in `.env`; Compose sets the address
      and turns the browser on. Rebuild both images; older ones lack nuclei,
      httpx and the exact scope rules.
- [ ] **Caido** (optional). `DAVID_PROXY_URL` and
      `AEGIS_ASSESSMENT_PROXY_API_URL`, see `ENV_EXAMPLE.md`.
- [ ] **Test accounts** (optional). Two accounts with a `check_url`, for access
      control.
- [ ] **Limits.** Set a spending limit at the model provider. David stops at its
      token budget (3,000,000 tokens by default), not at an amount of money.

Build and start:

```bash
docker compose --profile david build david backend frontend probe-runner probe-egress
```

```bash
docker compose --profile david up -d
```

With Caido, add `--profile caido-assessment`.

Check everything at once. It opens the target's first page and sends the target
nothing else, apart from logins if accounts are given:

```bash
docker compose --profile david run --rm david preflight --target ginandjuice.shop
```

Go on only when it says "Ready for a run". A `WARN` line means that David works
with less.

## 2. The run

- [ ] On `/agent`, pick **David**, enter the target, leave **Writes** on *refuse*
      for the first run.
- [ ] Watch: planner thoughts and tool calls appear, the cost counts up, the
      attack graph and "Work performed" fill.
- [ ] Send a **Steer** note. The planner and running workers should take it up.
- [ ] Press **Stop**, then **Resume David run**. It should go on, not start again.
- [ ] Restart the service in the middle (`docker compose restart david`). The run
      should go on by itself within about 15 seconds.
- [ ] Second run with **Writes** on *ask me*: a question appears before each
      request that may change data. Try decline and allow.
- [ ] After a run: **Retest David findings**. On an unchanged target, confirmed
      findings should come back as reproduced.

## 3. What to look at

In `data/david-runs/<session>/report.md`:

| Question | Where |
|---|---|
| Are confirmed findings real? Check each by hand | Findings, with request ids |
| Did it stop too early? | Surface not tested, and the planner's reason |
| Did it miss signs it had seen? | Leads nobody followed |
| Did it repeat itself? | Intents and outcomes |
| What did it change? | State-changing requests |
| What did it cost? | Model usage |

Things only a real model can show, so look closely:

- whether the planner splits work well between the specialists;
- how often `record_finding` is refused, and for good reason;
- whether the surface gate helps or only costs an extra round;
- whether `race_test` and `blind_test` are used at the right moment;
- whether the model declines tasks (intents that failed with "the model declined");
- whether prompt caching works (Cache read should be far above Input).

## 4. Compare

Run David, Prowl and ARTEX on the same target with the same model where that is
possible, three times each, because runs differ. Note for each: wall time,
cost, confirmed findings, false positives, and known bugs missed. Only then does
"as good as ARTEX" mean something.

## 5. Not covered by the tests so far

- A real model, OpenAI's and Ollama's own servers.
- The probe-runner image with its real base, Chromium and nmap, and David's own
  image, built and running together with the whole Compose stack.
- The /agent page together with the real backend and David. Starting a run, the
  write question and the retest button were tried in a browser against a stand-in
  backend; the panels were not.
- Logins with CAPTCHA, passkeys, or codes by email or text message: not
  supported. Give a session for those accounts.
