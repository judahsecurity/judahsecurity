---
name: graphql
description: GraphQL introspection, batching and object-level access across the schema.
needs_sandbox: false
---
A GraphQL endpoint is one URL over many operations. Map it first, then test the
operations like any other endpoint.

## Map it
`check_graphql` probes the endpoint in a few recorded requests: whether
introspection answers (the whole schema), whether it accepts GET (which widens
CSRF and caching questions), and whether it runs batched or aliased queries in
one request (which multiplies any brute force or rate-limited action). If
introspection is off, the errors often still suggest field names.

## Test the operations
- **Object access:** a query or mutation that takes an id is an access-control
  test — read or change an object you do not own, and compare identities, just
  as for REST (see access-control).
- **Hidden mutations:** the schema names mutations no page calls. Admin or
  internal ones reached by an ordinary account are the prize.
- **Depth and aliases:** a deeply nested or alias-multiplied query can be a
  resource problem; probe gently and stop — do not run a denial of service.
- **Injection:** arguments reach resolvers and then databases; test them for
  injection like any other input.

## Proof
Cite the recorded GraphQL requests. For an access crossing, show the owner's
data returned to another identity, controlled by that identity reading its own.
