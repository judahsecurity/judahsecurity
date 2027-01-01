---
name: oidc
description: OAuth and OpenID Connect logins; redirect addresses, PKCE, code reuse, and what the client checks.
needs_sandbox: false
---
A login through a provider has two sides that can each be wrong: the provider,
which hands out codes and tokens, and the application, which accepts them.

## The provider
1. Start a login in the application. The address it sends the browser to is the
   authorization request: it has `client_id` and `redirect_uri`.
2. Call `check_oidc` with the issuer and that address as `authorization_url`.
   It changes one thing at a time and compares with a client that does not
   exist. CANNOT TELL usually means the provider decides only after the login:
   give an account that is logged in there (`as_identity`).
3. With writes allowed, `redeem` also tries the codes: twice, without the PKCE
   verifier, and for another redirect address.

The provider is often a third party. If it is out of scope, leave it alone and
test only the application.

## The application
Test its callback address with `http_request`, as your own two accounts:
- **state:** is a callback without `state`, or with one from another session,
  accepted? Then an attacker can log a victim in to the attacker's account.
- **code of another account:** does a code given to one account log in a session
  that started as the other?
- **tokens it takes itself:** if it accepts an ID token directly, is the
  signature, `aud`, `iss`, `nonce` and `exp` checked? Change one at a time.
- **account linking by email:** is an unverified email from the provider enough
  to enter an existing account? Use only accounts you own.

## Proof
Foreign redirect accepted: cite that request, quote the `Location` header with
the foreign address, and use as control the request for a client that does not
exist. Severity depends on what arrives there: with a code or token it is an
account takeover; an error only is an open redirect. Another path on the real
host matters only if a page there passes the code on.
A provider that offers a weak option nobody uses is info or low.
