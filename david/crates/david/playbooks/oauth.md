OAuth and single sign-on
- Follow one login and write down each step: client id, redirect_uri, state, scope, nonce, code.
- check_oidc changes one thing at a time in that authorization request and says what is accepted. CANNOT TELL usually means it needs an account that is signed in at the provider.
- redirect_uri: another path, a subdomain, an added parameter, a second one. state: missing, fixed, or not checked.
- A code must work once, for one client, and with the right code_verifier. Try it twice, and without the verifier.
- Linking an account by an unconfirmed e-mail address can hand over an existing account; use your own two accounts.
- Do not test the identity provider itself unless it is in scope.
