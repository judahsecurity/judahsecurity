---
name: auth
description: Authentication and session flaws: login, registration, password reset, sessions, JWTs, CSRF and missing rate limits.
classes: jwt, csrf
tools: http_request, browse, race_requests, race_probe, blind_diff, relogin
---
Test the flows, not the passwords: never brute-force or spray credentials.

1. Login: username enumeration (different message, status, length or time for unknown vs known user, with `blind_diff`); whether failed attempts are limited (a few attempts only, then stop); whether the session cookie changes after login (fixation).
2. Sessions: cookie flags; whether logout invalidates the token server-side (reuse it after logout); whether a session from one account works after its password changes.
3. JWTs: decode them (base64) and record the algorithm and claims as a fact. Try `alg: none` with the signature removed, and a changed claim with the original signature; a 200 with the changed identity is the proof. Do not try to crack secrets.
4. Password reset: whether the token is in the response, predictable, reusable, not expiring, or accepted for another account; whether the reset link host follows a `Host`/`X-Forwarded-Host` header.
5. CSRF: a state-changing request (with writes allowed) that works without its CSRF token or with another account's, with cookies `SameSite=None` or missing.
6. One-time steps (codes, coupons, invites): `race_requests` to use one twice.

Prove with the requests: the forged token accepted, the reused token working, the enumeration difference in every send. Note what an attacker gains in the finding.
