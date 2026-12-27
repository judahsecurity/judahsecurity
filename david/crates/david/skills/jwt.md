JSON Web Tokens: does the server really check the signature and claims?

Start from a real token (login or token endpoint). Decode header and payload and keep the claim names and types. First show that the endpoint enforces the token at all: no token and a garbage token must both be refused. If they are not, the token is not what protects it.

Checks, cheapest first. Change one thing at a time:
1. Signature ignored: change a payload byte, keep the signature.
2. alg none: header {"alg":"none","typ":"JWT"}, then the payload, then an empty signature, keeping the final dot. Also None, NONE and nOnE.
3. Key confusion, for RS256 with a reachable public key (/.well-known/jwks.json): sign HS256 with the PEM as the secret.
4. Key headers: kid pointing at an empty file with an empty HMAC key, or an embedded jwk you generated.
5. Weak HS256 secret: a short list of common secrets, checked offline only.
6. Claims: exp removed or in the past.

Encoding is base64url without padding, over compact JSON. Compute it with run_command when you have it. Without it, encode carefully and decode your own result before sending: a wrongly encoded token is refused for the wrong reason.

Proof: a forged token that is accepted. The strongest form changes sub to another account and returns that account's object. Quote data from that response. Control: the same request with your own valid token, or with a garbage token, whose response does not contain the quote.

Not a finding: use of HS256, a public JWKS, a long lifetime, a token in local storage. A refusal of one variant closes only that variant.
