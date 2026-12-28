Access to other users' objects
- Needs two accounts. Register both, save them, and create one object with a unique marker as each.
- compare_identities on every endpoint that names an object: path, query, body and headers. Try reading, then changing and deleting, only on your own second account's object.
- Look also at lists, exports, nested objects, GraphQL ids and older API versions. A long random id is still an IDOR if another endpoint gives it away.
- Try the id twice in one request, as an array, and in another case; checks and lookups may read different ones.
- Proof: one request as the owner and one as the other account, quoting the owner's marker in both. Control: the other account reading its own object. A 200 with an empty or own object is not a finding.
