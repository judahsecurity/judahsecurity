---
name: patch_diff_review
description: Read when you have a vendor security fix (a commit, a release diff, a changelog entry or two package versions) and need to work out which bug it closed and how to check, safely, whether an authorized target is still exposed. Covers reading the diff, naming the bug class, mapping it to the target's reachable surface, and a non-destructive verification plan.
---

# Patch diff review

A security fix is a precise description of a bug written by the people who
know the code best. Reading it tells you what was wrong, where, and what input
reached it. This pack turns a fix into two things: a short statement of the
bug, and a verification plan that is safe to run against an in-scope target.

You are working an authorized engagement. The scope, the Rules of Engagement
and the approval gates apply to everything below. A diff never widens scope:
a host that is not in this run's scope is out of bounds even if it runs the
vulnerable version.

## 1. Get the two sides

* Prefer source: the fixing commit or pull request, a tag-to-tag compare of
  the release before and the release with the fix, or the two published
  packages unpacked side by side.
* Fetch as data, never run it. Cloning, installing or building fetched code
  waits for a person; read `load_skill('third_party_code_review')` first. A
  plain download plus `diff -ru`, `git diff --stat` and `git show` on a
  `--no-checkout` clone is enough for almost every review.
* Write down the exact versions on each side. Everything later depends on
  "fixed in X, present in everything before it on this branch".
* Security releases often bundle refactors. Use the advisory text, the commit
  message and the test files added with the fix to find the hunk that
  matters; ignore formatting, renames and dependency bumps unless the
  advisory points at them.

## 2. Read the fix

Look at what the patch adds, not only what it removes. Typical shapes:

| Added in the fix | Usual bug class |
|---|---|
| Length, range or index check before a copy or allocation | Out-of-bounds read or write, integer overflow |
| Ownership or tenant check on a lookup (`where owner_id = ...`) | IDOR / broken object-level authorization |
| Role or permission check on a route or handler | Missing function-level authorization |
| Escaping, encoding or a sanitizer on output | XSS or template injection |
| Parameterized query in place of string building | SQL or NoSQL injection |
| Path normalisation, `..` rejection, base-directory check | Path traversal / arbitrary file read or write |
| Host or scheme allow list before an outbound request | SSRF |
| Disabled external entities, safe loader, type allow list | XXE or unsafe deserialization |
| Constant-time compare, signature or algorithm pinning | Authentication bypass, token forgery |
| Lock, re-check after acquire, idempotency key | Race condition / TOCTOU |
| Redirect target validation | Open redirect, token leakage |
| Rate or attempt limit | Brute force / enumeration |

For each changed function answer, in a few lines:

1. **Entry point:** which request, message or file reaches this code (route,
   handler, parser, job)? Follow callers up from the hunk until you reach
   something an outside user can send.
2. **Precondition:** what must be true to reach the vulnerable line
   (authentication, a role, a feature flag, a configuration value, a content
   type)?
3. **Trigger:** what property of the input made the old code misbehave
   (too long, negative, another user's id, a `..` segment, an internal URL)?
4. **Effect:** what the old code then did (read, write, execute, disclose,
   skip a check). Be specific about the worst realistic effect, and say when
   you are inferring rather than reading it in the code.

If the fix only adds a test or a log line, or you cannot connect the hunk to
an entry point, say so. "Unclear what this fixes" is a valid result; a
guessed bug class presented as fact is not.

## 3. Map it to the target

* Fingerprint the version from evidence you already have or can collect
  passively: response headers, asset paths with version strings, generator
  tags, changelog or `package.json` files the site serves, API version
  endpoints. Record where each version claim came from.
* A version below the fix is a lead, not a finding. Backports, vendor
  patches and configuration can close the bug without changing the version
  string, and the entry point may be disabled.
* Confirm the entry point exists on the target (the route answers, the
  feature is enabled) before planning any active check.

## 4. Verify safely

Pick the least intrusive check that distinguishes "fixed" from "not fixed":

1. **Behavioural differential.** Send the benign form of the trigger that
   the old and new code answer differently without causing harm: a boundary
   value the fix now rejects with a validation error, a `..` segment that the
   fix normalises, another test identity's object id you own on both sides.
   Compare against a control request.
2. **Out-of-band confirmation** for blind classes (SSRF, XXE, injection that
   reaches a resolver): use the organization's OOB server through
   `run_oob_callback_workflow`, never a third-party collaborator.
3. **Read-only proof.** For disclosure bugs, show that data you are entitled
   to see in one identity is visible in another, using accounts the engagement
   provides. Never read other customers' data to prove a point.

Do not:

* send memory-corruption triggers, crash payloads or anything meant to hang
  or exhaust a service unless the Rules of Engagement explicitly allow
  availability testing on that host;
* write, delete or modify data that is not yours to change;
* chain into code execution or persistence to "prove impact";
* run a public exploit or proof of concept as published.

Each request goes through the normal tools, so it is scoped, recorded and
counted. Stop after the minimum number of requests that answers the
question.

## 5. Report

Write the result as:

* **Fix:** link or identifier, versions on each side, the hunk that matters.
* **Bug:** class, entry point, precondition, trigger, effect, with what was
  read in code versus inferred.
* **Target exposure:** version evidence, entry point present or not, and the
  verification result with its evidence ids.
* **Verdict:** `exposed` (behavioural or OOB evidence), `likely exposed`
  (version and entry point, no safe active check possible), `not exposed`
  (the check shows fixed behaviour), or `unknown`.

Only `exposed` with evidence becomes a finding. The rest are leads or facts
for the operator.
