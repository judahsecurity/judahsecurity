Cross-origin access
- Send Origin with a foreign site, with null, and with names that look like the trusted one: a prefix, a suffix, a subdomain.
- It matters only if the answer names that origin, allows credentials, and holds private data. A star never goes with credentials.
- Check whether the session is a cookie that is sent cross-site at all.
- Proof: a private answer as an account, with the foreign origin allowed. Control: the same request with no Origin or a refused one.
