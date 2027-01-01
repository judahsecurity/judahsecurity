GraphQL
- Find the endpoint: /graphql, /api/graphql, /query. map_javascript lists the operations the site uses.
- Ask for the schema once. If it is refused, wrong field names may be answered with suggestions.
- Every operation is an endpoint of its own: compare them as anonymous and as two accounts, also objects reached through others and lists by id.
- Arguments are inputs: strings go into databases, so use test_injection on the variables.
- A visible schema alone is low or info. Do not send deeply nested queries.
