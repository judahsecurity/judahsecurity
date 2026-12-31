---
name: auth-and-tokens
description: Login, session and JWT weaknesses; forge or reuse a token and show what it opens.
needs_sandbox: false
---
Authentication decides who you are; a session or token carries that decision.
Test both the login and the token the login hands back.

## The login
- Does a failed login differ from an unknown user in a way that reveals which
  accounts exist? Does lockout or rate limiting exist for password guessing?
  Do not actually brute force; show the gap and stop.
- Password reset: is the token long and unguessable, single-use, and bound to
  one account? Does the reset page leak it in a redirect or referrer?
- Does logging out, or changing the password, end other sessions?

## The token
Use `check_jwt` on a token or on the response that issued one. It reads the
header and claims and flags what to test — it proves nothing itself. Then test
with `http_request`:
- **alg none / alg confusion:** does the server accept a token whose signature
  was stripped, or one signed with a different algorithm?
- **weak secret:** an HS256 token signed with a guessable secret can be forged;
  `check_jwt` tries a short list locally.
- **claim trust:** change a role, id or tenant claim and re-sign (if you can),
  or swap a token between your own accounts, and see what is accepted.

## Proof
For a forged or altered token, cite the request it carried and show what the
response let you reach. Control with the same request carrying an invalid token,
which must be refused. Keep to your own accounts and roles.
