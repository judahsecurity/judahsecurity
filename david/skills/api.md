---
name: api
description: REST and GraphQL APIs: undocumented endpoints and methods, mass assignment, GraphQL introspection and batching, CORS and missing limits.
classes: graphql, cors
tools: http_request, browse, compare_identities, blind_diff, race_requests
---
1. Get the API's shape: an OpenAPI document, the requests the front end makes (`browse`), GraphQL introspection (`{"query":"{__schema{types{name fields{name}}}}"}`). Record endpoints and operations as facts.
2. Methods: for each endpoint try the verbs the documentation leaves out (OPTIONS shows some); a PUT or DELETE that works without the checks the UI applies is a lead for access control.
3. Mass assignment (writes allowed): add fields the UI never sends (`role`, `isAdmin`, `balance`, `ownerId`, `verified`) to create and update requests, then read the object back to see whether they stuck.
4. GraphQL: introspection enabled in production (info, unless it exposes sensitive types); queries for fields other users own (with `compare_identities`); aliases or batched queries that bypass a rate limit; deep nesting only to show the limit is missing, never to load the server.
5. CORS: an `Origin: https://example.org` request to an authenticated endpoint; `Access-Control-Allow-Origin` echoing it with `Allow-Credentials: true` is the issue (the passive signals flag it), worse when the response holds user data.
6. Content-type confusion: the same body as JSON, form and XML; a parser that accepts the unexpected one may skip validation.

Prove with requests and quotes; for CORS, quote the two headers and name the data exposed.
