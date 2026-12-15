# Host egress guard

A second fence behind probe-egress's own scope checks: an nftables table on
the Docker host that lets probe-egress (the only sandbox component with a
route out) reach only the addresses of the approved scope. Prowl never
installs it by itself.

| File | What it does |
|---|---|
| `docker-compose.egress-guard.yml` | Opt-in service (`--profile egress-guard`), host network, `NET_ADMIN` only, runs `guard.sh` |
| `guard.sh` | Loads the ruleset, then keeps the allow sets current: long-polls `GET /api/v1/admin/sandbox/egress-guard/feed` (returns within about a second of a scope change, else after `GUARD_INTERVAL` with fresh DNS answers) and swaps the sets in one `nft -f` transaction. SIGHUP refreshes at once; `GUARD_ONCE=1` runs one round (cron / systemd timer) |
| `selftest.sh` | From the guarded source: an in-scope connect must pass, an out-of-scope one and 169.254.169.254 must be dropped; on the guard host also checks the table and its counters |
| `report.sh` | Summarises drops from the kernel log (`PROWL-EGRESS-DENY`, `-NEVER`, `-FAILCLOSED`) and the table's counters; `--json` |

## Modes

- `GUARD_MODE=log` (default): out-of-scope traffic is logged and passes. The
  never-list (cloud metadata, link-local, loopback, unspecified, multicast)
  is dropped in both modes.
- `GUARD_MODE=enforce`: out-of-scope traffic is dropped. If the ruleset
  cannot be loaded (bad export, feed unreachable at start, nft error) the
  guard loads a fail-closed table that drops every new connection from the
  source, retries the full ruleset every round, and exits 2 only if even that
  table cannot be loaded. A refresh that fails keeps the previous sets in
  force. Stopping the guard leaves the table in place
  (`GUARD_KEEP_ON_EXIT=0` to remove it; `nft delete table inet prowl_egress`
  by hand).

## Feed

`AGENT_EGRESS_GUARD_FEED_TOKEN` (backend, at least 24 characters) enables the
feed; put the same value in `rules/feed-token`. The feed covers every
organization's live sessions, because the guard protects the one
probe-egress they share: treat the token as a platform operator credential.
Formats: `nft-sets` (the refresh), `nft` (full ruleset), `json`. Audited as
`sandbox.egress_guard.feed` when the enforced address set changes.

Limits: addresses are resolved by the backend, so a target whose DNS answers
differ per resolver can still be refused by the guard (probe-egress resolves
itself); wildcard scope entries cannot be listed; the backend keeps live
session scope in memory per process, so with several backend replicas point
the guard at one of them or expect only that replica's sessions.

## Check

    GUARD_MODE=enforce ... up -d egress-guard
    deploy/egress-guard/selftest.sh --in app.example.com:443 --out example.org:443
    deploy/egress-guard/report.sh

`backend/tests/test_f1_egress_guard.py` runs `guard.sh`, `selftest.sh` and
`report.sh` against the kernel in a three-namespace lab
(`PROWL_LIVE_NFT=1`, root, nft, pyroute2).
