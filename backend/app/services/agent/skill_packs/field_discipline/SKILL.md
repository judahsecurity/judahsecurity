---
name: field_discipline
description: Field methodology for external and application testing. Check who owns a target before the first packet, treat empty scans as tool failures until proven, scope every negative, and re-run configuration probes right before a finding is published.
---

# Field discipline

Each rule is a cue, what to do, and why. They come from mistakes that are easy
to make under time pressure: testing someone else's host, reporting a stale
result, or turning one refused request into "not vulnerable".

## Before the first packet

* **Cue: a new IP, host or CIDR you are about to touch.** Confirm it is in the
  engagement scope *and* that the organization owns it now (the asset
  inventory, the scope list and the address's own registration, not an old
  note or a DNS record). Why: DNS records outlive the infrastructure they
  pointed at; a stale record into someone else's address space is a hygiene
  finding to report, not a host to test.
* **Cue: a shared platform (CDN edge, hosting farm, mail provider, SaaS
  tenant).** Stop at the boundary. Test only what the organization controls
  and record the observation. Why: probing a provider reaches other customers.
* **Cue: intelligence that names a customer or partner host.** It can raise
  priority; it never grants permission. A separate principal needs separate
  written authorization.

## Enumeration and scanner output

* **An empty result is a tool failure until its own output says otherwise.**
  Check the scanner's completion line and error text before recording "no
  open ports" or "no paths". A missing privilege, a timeout or a wrong output
  format looks exactly like "nothing found" once it is filtered.
* **Prefer parsed output to grep.** Use `ingest_scan_output` for nmap XML,
  nuclei/httpx JSONL and ffuf JSON so counts come from the file, not from a
  column guess. Cross-check a surprising zero against the raw count.
* **"Not in certificate logs" is not "not there".** Wildcard certificates hide
  individual names; only resolution of candidate names finds them.
* **Read what every response leaks.** Redirect `Location` headers, CSP
  `connect-src`/`frame-ancestors`, error bodies and JS bundles name internal
  and third-party hosts no inventory has. Resolve them and check scope before
  probing.

## Negatives have a scope

* **Cue: a 401/403/404 or a blocked payload.** Record it with
  `record_fact(outcome="negative", observation_scope={actor, method, path,
  status_code, untested_dimensions})`. The result holds for that identity,
  method and path only. Another role, another method, another content type or
  a sibling path is still untested.
* **Diff error pages, not just successes.** Several distinct 404 bodies on one
  host usually mean several layers (edge proxy, gateway, application). Work
  out which layer answered before concluding anything about the service
  behind it.
* **Dashboards and monitoring consoles hold credentials.** A reachable login
  page on such a product deserves the vendor's documented anonymous and
  default-configuration checks before it is written off.

## Before publishing a finding

* **Re-run the configuration probe immediately before filing.** Headers, TLS
  settings, exposed files, open directories and CORS policies change between
  the first observation and the report. File only what the fresh response
  shows, and cite that fresh evidence id.
* **A scanner match is a lead.** A nuclei template hit, a version banner in an
  affected range or a reflected payload needs the proof the finding class
  requires (see the specialist's own proof rules).
* **One request, one identity, one moment.** Say which identity, which
  request and when. If a retest later shows it fixed, a new reproduction is a
  regression of the old finding, not a new one.
