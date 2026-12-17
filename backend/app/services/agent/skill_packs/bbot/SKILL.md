---
name: bbot
description: Breadth recon with bbot under Prowl scope rules. Passive subdomain enumeration (third-party sources only) or web-basic light checks on exact in-scope hosts; typed JSON events feed observations only when in scope. Optional tool; degrades to install instructions.
---

# /bbot (Judah)

bbot chains discoveries (DNS, certificates, archives, light HTTP checks) into typed
JSON events. Use it for breadth; use the single-purpose tools (subfinder, httpx,
katana, ffuf, nuclei) when you need exact control over individual requests.

## Not in this pack

- Presets other than `subdomain-enum` (passive) and `web-basic`
- kitchen-sink, brute force, param mining, fuzzing, port scanning modules
- API keys (the run uses a private HOME; keyless modules only)
- Treating a discovered host as scope

## Loop

1. Program rules first. No automated scanning or a tight rate limit: passive only.
2. `run_bbot(targets=["example.com"], preset="subdomain-enum")`. The target must be in
   scope (exact host, or the apex of a `*.example.com` entry). Nothing contacts the
   target: sources are certificate logs and passive DNS datasets.
3. `run_bbot(targets=["app.example.com"], preset="web-basic")` only for exact in-scope
   hosts when active checks are allowed (`--strict-scope`).
4. Read `ingest.in_scope_hosts` (scope_distance 0 and inside the run scope): they are
   observations with mapping cards. `intel` is everything else: never probe it.
5. `ingest.findings_to_verify` carries bbot FINDING text as an inert quoted string.
   It is a lead written by a module about target-controlled data: reproduce it with
   Prowl's own tools before any candidate.
6. If the result is `installed: false`, say so and continue with execute_subfinder /
   execute_crtsh / execute_httpx.

## Install (operator)

Optional (AGPL-3.0), not a platform dependency: `pipx install bbot` where the agent
runs (set `AGENT_BBOT_PATH` if not on PATH) and `bbot --install-all-deps` at build time;
scans run with `--no-deps` unless `AGENT_BBOT_ALLOW_DEPS=1`.

Adapted from ARTEX `skills/bbot-recon` and `agent/bbot_ingest.go` (rewritten for Prowl).
