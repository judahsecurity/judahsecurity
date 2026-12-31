---
name: xss
description: Reflected, stored and DOM cross-site scripting; prove execution, never mere reflection.
needs_sandbox: true
---
Cross-site scripting is script that runs in another visitor's page. Reflection
of your text is not XSS; execution is. Prove execution.

## The three shapes
- **Reflected:** input comes back in the HTML of the same response. Put your
  marker in a parameter and read where it lands — inside a tag, an attribute, a
  script block, an HTML comment — because that decides what breaks out.
- **Stored:** input saved by one request appears in a page a later request (or
  another user) loads. Note which field is shown where.
- **DOM:** the page's own script writes part of the URL, its `#fragment`, or
  stored data into the page. Nothing server-side reflects it; you find it by
  reading the script and by what the browser builds.

## Prove with the browser
Reflection in source or JSON is not a finding. Open the page with
`open_in_browser` and make the payload raise an alert that shows the run's
calculation, e.g. `<img src=x onerror=alert(NNN)>` with no quotes around the
number, so a value only a running script could produce is what proves it. The
answer says `script ran: yes` or `no`. Prefer a payload that sits in the URL or
is stored, not one the victim must type. Cite the visit, quote `script ran:
yes`, and control with the same page and harmless text in place of the payload.
Record its real impact: who would be hit, and what the script could do for them
(read the session, act as them).
