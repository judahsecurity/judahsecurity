Cross-site request forgery
- Only state-changing requests that a browser sends with a cookie count. A token in an Authorization header is not sent by itself.
- Check SameSite on the session cookie first: Lax stops cross-site POST, Strict stops all of it.
- Leave the token out, send an empty one, and use the token of your other account. Try GET instead of POST, and text/plain or a form body where JSON is expected.
- Remove Origin and Referer, then set them to another site.
- Proof: the change, read back afterwards, made by a request with a foreign Origin and no valid token. Say what an attacker gains; logging someone out is not worth reporting.
