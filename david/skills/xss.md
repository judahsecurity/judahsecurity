---
name: xss
description: Cross-site scripting (reflected, stored, DOM), HTML injection, open redirects and prototype pollution, confirmed in a real browser.
classes: xss, open-redirect, prototype-pollution
tools: http_request, browse
---
1. Find where input comes back: send a unique harmless marker (`dvd7k2q`) in each parameter and look for it in the response. Note the context: HTML text, an attribute (quoted or not), a `<script>` block, a URL, JSON read by JavaScript.
2. For each context, send the smallest probe that breaks out of it: `<b>dvd</b>` in text, `"dvd` in a quoted attribute, `'-alert(1)-'` in a script string, `javascript:alert(1)` in a URL. Check whether `<`, `>`, `"` and `'` come back encoded (the passive signals flag unencoded reflections).
3. Confirm execution with `browse` on the URL carrying `alert(document.domain)` (or an event handler such as `<img src=x onerror=alert(document.domain)>`): a dialog in the result is execution. For stored XSS, submit the payload where it is saved (only with writes allowed) and `browse` the page that shows it.
4. DOM XSS: `browse` with the payload in the fragment or query and look for the dialog; check the console errors for sinks that choked on it.
5. Open redirect: a `redirect`, `next`, `url` or `returnTo` parameter that sends a 30x `Location` to `https://example.org/` you chose. Note whether it works after login (worse).

A finding needs execution (a dialog seen by `browse`) or, for HTML injection, your markup rendered as markup; reflected but encoded is not a finding. Use `alert(document.domain)` or a marker, never payloads that send data anywhere.
