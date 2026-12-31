---
name: known-issues
description: Use nuclei's offline templates to surface known exposures, then reproduce each before reporting.
needs_sandbox: true
---
Known-issue scanning catches the exposures that templates already describe:
leaked config, default pages, exposed panels, published CVEs. It is a source of
leads, not of findings.

## Running it
`scan_known_issues` runs nuclei's pinned offline templates against one URL in
the sandbox. It uses harmless severities only and excludes denial-of-service,
brute-force and fuzzing templates, and stays in scope. Give a small, specific
set of tags (`exposure`, `misconfiguration`, a product name, `cve`) so the scan
is short; a bare run over everything is slow and noisy. Every request it makes
is recorded.

## Turning a match into a finding
A nuclei match is a claim by a template, nothing more.
1. Read what it matched: the request id and the quote the template keyed on.
2. Reproduce it yourself with `http_request`, and read the response.
3. Judge the real impact on this target — a matched template for software that
   is not actually affected, or a page behind authentication, is not a finding.
4. Record it with `record_finding`, citing your own reproduction and a control,
   not the scanner's word. Severity follows impact here, not the template's
   label.

If a match cannot be reproduced, it was a false positive: note it and move on.
