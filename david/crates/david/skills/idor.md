Object-level access control (IDOR / BOLA): the server checks that the caller is logged in, not that the object is theirs.

Where: ids in paths, query and body (id, user_id, account_id, org_id, tenant_id), GraphQL arguments and node(id:), export and download links, ids leaked by lists, Location headers or scripts.

Steps
1. Find an object one account owns: its marker, or a list only it sees. Read it as the owner first.
2. Send the same request as the other account and as anonymous. compare_identities does this in one call.
3. If direct access is refused, try what is often guarded less, one change at a time: an older API version (/v1/ for /v2/), an export or download route for the same object, the owner's id in a tenant or account field, a repeated parameter (?id=mine&id=theirs), an encoded id decoded and re-encoded with the owner's value, a nested object under a parent the account can reach.
4. One foreign object is the whole proof. Do not walk through ids.

Proof: cite the owner's request and the other account's, and quote owner data that is in both. Control: the other account reading its own object.

Not a finding: a 200 with an empty list, redacted fields or a refusal in the body; guessable ids alone; data that is public to everyone (check anonymous). A 400 may be a malformed request rather than an access check, so repeat it well formed before recording a dead end.
