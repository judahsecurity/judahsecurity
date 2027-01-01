JSON web tokens
- Read the header and the claims first: algorithm, kid, jku, role, user id, expiry.
- Start with check_jwt: it tries a wrong signature, alg none and well-known secrets. By hand, try alg none with an empty signature, a changed claim with the old signature, and an expired token. Each one is a single request to an endpoint that needs a login.
- RS256 with a public key in reach: sign with HS256 using the key's text. A kid that names a file or a row is an input like any other.
- HS256: check a short list of common secrets offline with run_command, without any request.
- Proof: the protected answer to the forged token. Control: the same token with a broken signature, which must be refused. If both are accepted, the endpoint may not need a login at all.
