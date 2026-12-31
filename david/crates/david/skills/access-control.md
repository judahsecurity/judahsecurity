---
name: access-control
description: Reach or change another identity's objects and functions; prove it across two identities.
needs_sandbox: false
---
Access control is about who may see or do what. A finding here needs two
identities, because one identity alone cannot show that a boundary was crossed.

## Where to look
- Any URL or body that names an object: an order id, a user id, a file key, an
  invoice number. Change the identifier to one you do not own.
- Functions, not only reads: the edit, delete, cancel, refund, invite,
  role-change and export actions. A server often guards the page that shows a
  button and forgets the request the button sends.
- The admin area and internal APIs reached as an ordinary account.
- The same object through a second route: a REST id that also appears in a
  GraphQL node, a web page, an export or a webhook.

## How to test it cleanly
1. As owner, read or do the thing to your own object. Note a value only you
   should see (its marker).
2. As a second account, and as anonymous, send the same request for the
   owner's object. `compare_identities` sends it as several identities at once
   and compares status, similarity and whether the owner's marker came back.
3. Decide per identity: a 200 with the owner's marker is a read crossing; a
   write that takes effect (confirm by reading it back as the owner) is a write
   crossing. A 401/403/404, or a response with none of the owner's data, is not.

## Proof
Cite requests made as two different identities (anonymous, with no session,
counts as one). Quote data in the crossing response that belongs to the owner.
As control, use a request the other account is allowed to make — reading its
own object — whose response does not carry the owner's marker. Watch for
objects that are public by design, and for ids that are unguessable secrets
rather than access control.
