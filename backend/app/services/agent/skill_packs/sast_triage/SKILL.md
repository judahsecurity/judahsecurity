---
name: sast_triage
description: Read when you are given static analysis results (from an MCP code-scanning server, a SARIF or JSON report an operator uploaded, or a scanner run in the sandbox) and must decide which results are real. Covers reading a result, reachability from an entry point, exploitability, common false-positive patterns, and how to record the outcome.
---

# SAST triage

Static analysers report patterns, not vulnerabilities. A result says "data
that looks like it could come from outside reaches a call that looks
dangerous". Your job is to decide, result by result, whether that is true in
this code base and whether anyone outside could make it happen.

Work only on code and reports the operator gave this engagement. Source code
is evidence: do not run it, install it or build it without the approval the
`third_party_code_review` pack describes.

## Input

* **From an MCP server:** list results, then fetch each result's file and the
  lines around it. Prefer the server's own "code flow" or "trace" when it has
  one.
* **From an uploaded report:** SARIF (`runs[].results[]` with `ruleId`,
  `locations`, `codeFlows`) or a scanner's JSON. Read it from the session
  workspace as data.
* Group results by rule and by sink first. Fifty results from one rule on one
  helper function are usually one decision.

Triage the highest severity and the most reachable code first: request
handlers, deserializers, file and URL fetchers, authentication and
authorization code.

## For each result

Answer four questions and write the answers down.

### 1. Is the source really attacker-controlled?

Follow the value back from the sink. It is controlled when it comes from a
request (path, query, body, headers, cookies), an uploaded file, a message
queue fed by users, or a database field users can write. It is usually not
controlled when it is a constant, a configuration value only operators set, a
server-generated id, or the output of a strict parser (an integer, an enum, a
UUID).

### 2. Is the path reachable?

Find the entry point that leads to the code: a route, an RPC method, a job
fed by user data, a CLI only admins run. Note:

* authentication and role required to reach it;
* feature flags and configuration that switch it on or off;
* dead code, test code, examples, vendored copies that are never imported,
  and build scripts (normally out of scope for the target).

### 3. Does anything on the way neutralise it?

Check every step between source and sink for validation, allow lists,
encoding, parameterisation, type conversion or a framework default that
already handles it. Common neutralisers analysers miss:

* ORM query builders and prepared statements (the "SQL injection" is a bound
  parameter);
* template engines with auto-escaping on (the "XSS" is escaped on output);
* path joins followed by a base-directory check or a resolved-path compare;
* outbound HTTP through a client that pins hosts or refuses private ranges;
* numeric casts, regex allow lists with anchors, enum lookups.

And common reasons a sanitiser does not help:

* it runs on a different value than the one reaching the sink;
* it is the wrong kind for the context (HTML escaping before a SQL query or a
  shell command, URL encoding before a file path);
* it can be bypassed (a deny list, a non-anchored regex, a check before a
  decode or a normalisation step);
* a second path to the same sink skips it.

### 4. What would exploitation give?

Name the realistic effect for this deployment: data read across tenants,
code execution, authentication bypass, file read, request forgery. Consider
the preconditions from step 2. A reachable bug behind an admin-only page with
CSRF protection is real but rated lower than the same bug on an anonymous
endpoint.

## Typical false positives

* Hard-coded or test credentials in test fixtures, examples and docs.
* "Weak hash" for non-security uses (cache keys, ETags, checksums).
* "Insecure random" for values that are not secrets.
* Command execution with a fixed argument list and no shell.
* Deserialization of data the service itself signed and verified first.
* Regex denial of service on patterns that only see short, bounded input.
* Findings in vendored, generated, minified or third-party code the
  application does not ship or call.
* Duplicates: the same flow reported by several rules or at several
  intermediate lines.

Treat each as a hypothesis to check, not a rule to apply blindly.

## Confirm on the target when you can

A static result becomes a finding only with evidence:

* map the entry point to a URL on an in-scope host and confirm it answers;
* run the least intrusive check that shows the behaviour (a boundary value, a
  harmless marker, an identity you own on both sides, an OOB callback to the
  organization's server for blind sinks);
* never run destructive payloads, and stop at the first request that answers
  the question.

If the code is not deployed on an in-scope host, or no safe check exists,
record the result as a lead with your reasoning instead.

## Record

For every result triaged keep one line: rule, location, verdict, reason.
Verdicts:

* `true positive (confirmed)`: reachable, not neutralised, shown on the
  target with evidence. This becomes a finding with the code location, the
  flow and the evidence ids.
* `true positive (unconfirmed)`: reachable and not neutralised in code, but
  not shown on a target. A lead for the operator.
* `false positive`: name the neutraliser or the reason (unreachable, not
  controlled, test code).
* `needs review`: you could not decide; say what information is missing.

Report counts per verdict and per rule at the end, so the operator can tune
the analyser and suppress noisy rules.
