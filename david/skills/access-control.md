---
name: access-control
description: IDOR and broken access control between accounts and roles, proved by comparing what different accounts can read or change.
classes: idor, access-control, auth-bypass
tools: http_request, compare_identities, browse, relogin
---
You need two accounts (and anonymous) to prove anything here; the test accounts are listed above.

1. Find objects each account owns: as each account, list its own orders, documents, messages, profiles, invoices (`browse` the screens or call the API). Note their ids and the markers that identify the owner.
2. For every endpoint that names an object (`/orders/1001`, `?doc=55`, a JSON body field `userId`), use `compare_identities` with the owner first, then the other account and anonymous. EXPOSED (another account's response holds the owner's marker) is the proof; SAME CONTENT is strong but check it is not a public page.
3. Vertical: call admin or staff endpoints (found by recon, or by name: `/admin`, `/api/users`, `role`, `isAdmin`) as a normal account and as anonymous.
4. Writes (only when allowed): the same check on update and delete endpoints, on an object you created for this purpose. Never change or delete another real user's data; read it back to show the change happened.
5. Try the usual bypasses on a refused call: another HTTP method, a trailing slash or `;`/`.json` suffix, an `X-Original-URL` header, an id in another format (UUID vs number, array, wrapped object).

The finding must cite requests made as two different identities (code checks this): the owner's and the other's. Name both accounts and the object in the description. A 200 with an empty or generic body is not access.
