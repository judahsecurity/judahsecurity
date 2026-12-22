---
name: http
description: HTTP-level issues: request smuggling, cache poisoning and cache deception, host header attacks.
classes: smuggling, cache-poisoning
tools: http_request, blind_diff, run_command
---
These attacks can affect other users of a shared cache or connection. Stay with detection and harmless markers, and use a cache buster (a unique query parameter) on every probe so you poison nothing real.

1. Host header: change `Host` (and `X-Forwarded-Host`, `X-Host`, `Forwarded`) to `dvd7k2q.example.org`; the value reflected into links, redirects or password-reset emails is the issue.
2. Cache poisoning: find unkeyed inputs (`X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Original-URL`, unusual query parameters) that change the response; send the probe with a cache buster, then the same URL without the header, and show the cached response kept your marker (`Age` or `X-Cache: HIT` headers help).
3. Cache deception: a private page fetched as `/account/profile.css` or `/account;x.js` that the cache stores; show it served to anonymous with the cache buster.
4. Request smuggling: only detection by timing (a CL.TE or TE.CL probe that makes the back end wait) with `blind_diff`, sent against a cache-busted URL; record a confirmed desync as a finding without sending a payload aimed at other users.
