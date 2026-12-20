# x1-wire-race: raw wire HTTP, synchronized races, smuggling on the pinned path

Audit 6 gaps G1, G2 and G12 and security item 1. ARTEX commits 168fa124,
2da648a8, 5a7f421d and 95c5cea7 were read for behaviour only; no code, prompt
or text was used.

## 1. Security fix: `test_request_smuggling` (audit security item 1)

Before, the probe opened `asyncio.open_connection(host, port)` on the host
name. That skipped connect-time pinning, the never-list, RoE address
exclusions, scope-request pins, the assessment proxy, the egress governor and
the request ceiling, and recorded nothing. An in-scope name that resolved (or
rebound) to an excluded, internal or metadata address was reached.

Now every probe goes through `raw_wire.send_sequence`:

- **Direct.** The host is resolved once by the assessment pinner and every
  address is judged. The checks are the never-list, the loopback-name rule
  (`AGENT_ASSESSMENT_REFUSE_LOOPBACK_NAMES`), RoE `scope_out` rules and
  approval pins. The TCP connection goes to a judged address, and TLS SNI
  keeps the host name.
- **With `AEGIS_ASSESSMENT_PROXY_URL`.** The connection is an HTTP `CONNECT`
  tunnel through the proxy. TLS inside the tunnel is verified with
  `AEGIS_ASSESSMENT_CA_BUNDLE`.
- **With the organization's upstream proxy (P49).** If it is `http://`, the
  connection is a `CONNECT` tunnel too. Any other scheme is refused: nothing is
  sent, rather than the proxy being bypassed.
- **On a proxy path,** the proxy resolves the name, as for all other
  assessment traffic. Metadata names and never-listed or RoE-excluded literal
  addresses are still refused before the tunnel opens.
- **Gates.** The run's scope applies (`assert_url_in_scope`). The pilot first
  pass refuses raw bytes. Every request counts against the request ceiling,
  and a call that would exceed it sends nothing. The per-host egress governor
  admits the connection.
- **Recording.** Every exchange is recorded (see §2).

All smuggling probes in one call share one pinner, so the host is resolved and
judged once.

Regression tests in `backend/tests/test_x1_wire_race.py`:

- `test_smuggling_refuses_a_name_that_resolves_to_loopback`: no connection is
  made, and the resolver is called once.
- `..._to_metadata`
- `..._an_roe_excluded_address`
- `test_raw_connection_goes_to_the_judged_address_with_the_name_kept`
- `test_raw_traffic_uses_the_assessment_proxy`
- `test_a_non_http_upstream_proxy_is_refused_not_bypassed`
- `test_metadata_literal_refused_on_the_proxy_path_too`
- `test_tls_keeps_sni_on_the_pinned_address`

## 2. Raw wire tool: `send_raw_http` (T78)

`backend/app/services/agent/raw_wire.py`; the tool is `ASMToolsManager.send_raw_http`.

### Input

- **`url`** selects and authorizes `host:port`. Then either:
  - `raw` (request text, characters 0-255 sent byte for byte) or `raw_b64`, or
  - a structured request:
    - `method`, `target`, `version` (e.g. `HTTP/1.0`);
    - `headers` as `[[name, value], ...]`, sent in that order and case,
      duplicates kept;
    - `body`;
    - `chunks` (chunked body; `terminate: false` leaves it open);
    - `line_ending` (`\r\n` or bare `\n`);
    - `host: false` (send no Host header);
    - `content_length` (`auto`, a value sent as is, or null);
  - or `requests`: a list of 1-4 of the above, pipelined on one connection.
    This is how a framing carrier is followed by a normal witness request on
    the same socket.
- **`identity`** adds a registered identity's headers and cookies to
  structured requests.
- **`timeout`**: 1-30 s.

### Limits

| Limit | Value |
|---|---|
| Requests per call | 4 |
| Bytes per request | 64 KiB |
| Bytes read per connection | 512 KiB |
| Raw bytes kept per side per exchange | 16 KiB |
| Overall timeout | 30 s |

### Response parsing (`parse_one`, tolerant)

- `Content-Length` (conflicting values are noted).
- Chunked, with trailers.
  - An incomplete trailer section keeps the body read so far and
    `last_chunk_start`, the offset of the last (zero-size) chunk (ARTEX
    5a7f421d idea).
  - A malformed size line is reported as `malformed_chunk`.
  - A truncated chunk keeps its partial data.
- Read-until-close.
- No body for `HEAD`, 1xx, 204 and 304; 1xx interim responses are skipped.
- Anything that does not parse is kept as raw bytes. Bytes left after the
  expected responses are reported as `unparsed_tail`, which is a desync hint.

### Recording

Each request/response pair is an `http_exchange` with:

- the usual `request` and `response` views;
- `response.header_list`, the headers in order with duplicates;
- `wire`: connection id, sequence index, pipelined flag, connected address,
  proxy, TLS/ALPN, framing flags, timeouts, and the raw bytes sent and
  received (bounded).

Cookie, Authorization, Proxy-Authorization, X-Api-Key, X-Auth-Token and
Set-Cookie values in the raw text are blanked before storage. Write methods go
to the write ledger.

### Write rules

Every request line in the bytes is checked against the run's write rules,
including request lines smuggled inside a body. A request with ambiguous
framing is checked as a POST, even if its method is safe. Ambiguous framing
means any of:

- CL together with TE;
- duplicate or conflicting CL;
- duplicate or obfuscated TE;
- an obfuscated or folded header;
- bare-LF line endings;
- bytes after the declared body;
- an embedded request line.

A run that keeps writes closed refuses these with `needs write permission`.
A DELETE needs its usual approval.

Flag: `AGENT_RAW_WIRE_TOOL` (default **on**; additive).

### Smuggling probe on the raw path (`smuggling_probe.py`)

Detection only. The probe runs these steps:

1. A baseline witness GET.
2. Timing probes:
   - CL.TE. Its next chunk-size line is complete and invalid, so a chain that
     uses TE throughout rejects it at once instead of timing out.
   - TE.CL. It is skipped when CL.TE already showed a signal, because against
     that chain it could leave bytes on a shared back-end connection.
   - TE.TE, with four obfuscations.
3. Only after a timing signal, a differential. The attack carries a
   `GET /aegis-desync-<nonce>` prefix and is followed by a pipelined witness on
   the same connection. A control (the same bytes framed by CL only, plus a
   witness) runs on another connection. A desync shows as the witness
   answered for the nonce path while the control's witness matches the
   baseline.

The prefix only lands on our own witness. Results are leads; there is still no
automated smuggling finding proof.

## 3. Synchronized races (T79)

`backend/app/services/agent/race_sync.py`.

### Modes

- **`last_byte_h1`.** Opens N connections with one shared pinner (one lookup,
  every address judged). TCP and TLS are completed first. Every byte except
  the last is written and drained, then the sender waits 150 ms. All the final
  bytes are then written back to back with no await between them. The release
  spread is reported (sub-millisecond on loopback).
- **`h2_single_packet`.** One connection with N HTTP/2 streams. Headers and
  all but the last body byte go out first. The server's SETTINGS are read and
  acknowledged. Then every stream's final DATA frame with END_STREAM goes out
  in **one write**. It needs TLS with ALPN `h2`, or prior-knowledge h2c when
  `h2_single_packet` is asked for explicitly on cleartext.
- **`auto`.** Uses h2 when TLS negotiates it; otherwise last-byte, with
  `fallback_reason`.

### New dependency

`h2==4.1.0`, with `hpack==4.0.0` and `hyperframe==6.0.1`, added to
`backend/requirements.in` and `backend/requirements.txt`. Without the package,
`auto` and `h2_single_packet` fall back to last-byte and say why.

### `test_race_condition`

The tool was rewritten on `race_sync.run_tool`. Its arguments:

- `concurrency`: 2-30, default 10 (was 15, max 50).
- `mode`.
- `requests`: distinct slots on one origin.
- `reads`: `{url, count}`, reads on the same barrier. This gives a mixed burst
  such as 3 redeems + 1 balance read.
- `identity` or `auth_headers`.
- `expected_unique_field`.
- `cleanup`: `{method, url, body}`, sent after the burst through the normal
  exchange.

Before anything is sent:

- every slot passes the write rules;
- the cleanup passes the scope and write rules (a DELETE cleanup needs the
  usual approval);
- the whole burst must fit the request ceiling.

The egress governor admits the burst once, because the requests must leave
together.

Every slot is recorded as an `http_exchange` with
`wire.race = {burst_id, slot, role, mode, release_offset_ms}`. A
`race_sync_probe` receipt holds:

- `synchronized`, `mode` and `release_spread_ms`;
- counts of writes, reads and write successes;
- `overrun_signal` and `indicators`;
- `exchange_ids` and `cleanup`.

A state-changing burst writes a `race_burst` and a `race_cleanup` row to the
run ledger. The cleanup row says what was undone, or that nothing was.

### Scoped race probe

`scoped_race_probe.probe_race` now releases its concurrent burst with
last-byte sync. It reports `sync`, and records every burst exchange through
`on_exchange`. Its callers are `scoped_race_assigned` and the scripted race
verifier, so the exchanges are stored as `http_exchange` and listed in
`burst_evidence_ids`. The burst counts against the request ceiling.

## 4. Mutation leases (G12)

`mutation_leases`:

- `test_race_condition` and `scoped_race_assigned` are state-changing tools.
  `test_race_condition` is a read only when every slot is an explicit
  GET/HEAD/OPTIONS. With no `method` and no `requests` it is a POST.
- `test_request_smuggling` always mutates.
- `send_raw_http` mutates when any request line, including smuggled ones, has
  a write method, or when the framing is ambiguous. Unreadable arguments count
  as a mutation.

They take per-host leases. `test_request_smuggling` and `scoped_race_assigned`
skip the baseline gate (`SELF_BASELINED_TOOLS`): each starts from its own
baseline, the witness GET for the first and the sequential control and
read-back for the second. `test_race_condition` and `send_raw_http` writes
still need a baseline GET.

## 5. Race cells need a synchronized receipt (ARTEX 95c5cea7 idea)

- **`record_surface_coverage(status=tested_clean, test_type=race_condition)`**
  is refused unless the cited evidence is one of:
  - a `race_sync_probe` with `synchronized` true, `last_byte_h1` or
    `h2_single_packet`, at least two writes and no overrun signal;
  - a `scoped_race_probe` with `sync.synchronized` true and no overrun.

  The receipt must be for the cell's path. A single exchange, or a pre-x1
  scoped receipt, no longer closes a race cell.
- **A verifier "refuted" verdict** on a race cell without such a receipt sets
  the cell to `inconclusive` instead of `tested_clean`.
- **The `scoped_race_overrun` proof kind** now requires both the hunter and
  the verifier receipts to carry `sync.synchronized` true in one of the two
  modes.

Flag: `AGENT_RACE_REQUIRE_SYNC_RECEIPT` (default **on**: it tightens a gate;
off restores the old closing rule).

The `business_logic` lane gains `test_race_condition`, with guidance not to
emulate races with sequential requests or threads. The `http_protocol` lane
gains `send_raw_http`, with guidance to put a witness request after the
carrier on the same connection.

## Class-lab twins

`harness/local_harness/benchmark/class_lab_wire.py` (loopback only; CLI:
`python -m local_harness.benchmark.class_lab_wire --class request_smuggling|race_condition --polarity positive|negative`).

### `request_smuggling`

The back end honours TE over CL. Each client connection gets its own
back-end connection.

- **Positive front:** frames by CL whenever CL is present and forwards the
  bytes as received.
- **Negative front:** refuses CL+TE, obfuscated TE and malformed header names
  with 400.

| Polarity | Result |
|---|---|
| Positive | CL.TE timing signal and TE.TE signals. The differential witness gets 404 for the nonce path, quoting the nonce, while the control witness gets 200. Verdict: `DESYNC SHOWN ON OWN CONNECTION`. |
| Negative | Every probe gets 400. Verdict: `Not detected`. |

While building the negative twin, an early version accepted
`Transfer-Encoding : chunked` (a space before the colon) and desynced. The
probe caught it; the twin now refuses such header names, as RFC 9112 requires.

### `race_condition`

`POST /api/redeem {code}`. The positive does check, waits 200 ms, then acts.
The negative checks and acts under a lock.

| Polarity | Burst of 8 redeems + 1 read |
|---|---|
| Positive | 8 of 8 succeed (release spread about 0.5 ms) |
| Negative | 1 of 8 succeeds (`write:409` × 7) |

The scoped probe confirms the positive with `sync.synchronized`.

## Bugs fixed nearby

1. `backend/app/services/finding_revalidation_service.py:50` (`_tcp_open`). The
   Validate button's TCP reachability check connected to the endpoint's host
   name directly. The scope check is name-level, so a name resolving to
   loopback, metadata or an uncovered private address was connected to. It now
   uses `connect_pinned(scope_pinner(scope))`, and nothing is connected
   without a scope. The HTTP half was already pinned (q5).
2. `backend/app/services/ssl_certificate_service.py` (`extract_certificate`)
   and `backend/app/api/routes/assets.py` (`POST /assets/extract-ssl-certs`):
   - The TLS connects went to raw IP or asset values. They now go through the
     organization's scope pinner, so metadata, loopback and private addresses
     the scope does not cover are refused. The route returns 503 when the
     scope cannot be read.
   - The parser read `getpeercert()` on a `CERT_NONE` socket. That call
     returns `{}` for an unverified certificate, so the feature never found a
     domain. The DER certificate is now parsed with `cryptography`.

Tests:

- `test_ssl_certificate_extraction_is_pinned_and_parses_unverified_certs`
- `test_revalidation_tcp_check_connects_only_to_judged_addresses`

## Left out

- Raw wire through an upstream proxy that is not `http://` (SOCKS or HTTPS
  proxy) is refused, not supported.
- Burst slots must share one origin. ARTEX allows different origins in
  last-byte mode.
- h2 single-packet sends no request bodies above the default flow-control
  window: bodies are capped at 16 KiB.
- No automated finding proof for request smuggling or for the generic
  `test_race_condition` receipt. The verified race proof stays the scoped race
  probe, which is now synchronized.
- The wire twins are not added to the scored class-lab manifest (`CASES`).
  They need a front/back pair rather than one handler, and run directly from
  their tests.
