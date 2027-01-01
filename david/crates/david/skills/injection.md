---
name: injection
description: Server-side injection into SQL, NoSQL, OS commands and templates; confirm by behaviour, not by an error.
needs_sandbox: false
---
Injection is user input that crosses from data into a query, a command, a
template or a parser. Confirm it by a behaviour you control, not by a stack
trace alone — many apps return errors for ordinary bad input.

## Find the sink
Note every place input reaches a backend: search and filter parameters, sort
and order fields, ids, JSON values, headers the app parses, and anything echoed
into a server-rendered template. One parameter at a time.

## Confirm by difference
- **SQL / NoSQL:** compare a true condition against a false one. If a value and
  a form that should mean the same thing return the same page, and a form that
  should mean nothing returns a different one, the input is being parsed, not
  bound. When the page shows no data and no error, do not judge by eye: put
  `{{condition}}` in your payload and call `check_blind`. If the page never
  changes at all, put `{{delay}}` inside the database's own sleep call. Close
  the quote or bracket you broke, and comment out the rest. NOT SHOWN rules out
  that payload only: try the other quote and number forms first.
- **OS command:** `{{delay}}` after `sleep` works where nothing can call out.
  Otherwise a blind callback is cleanest — put a harmless marker after a
  callback address and see whether the server runs it (see blind-and-callbacks).
  Never run a destructive command or anything that could remove data.
- **Template (SSTI):** send an arithmetic expression the template language
  would evaluate (a small sum) and look for the result, with a control that is
  the literal text. A result that is the sum, not the text, is evaluation.

## Prove it
A blind injection: record the finding with the `measurement_id` of
`check_blind`. Anything else: cite the request whose response shows the controlled behaviour and a control
request with a harmless value whose response does not. Read one record to show
reach if you must; do not dump tables, and change nothing. `sqlmap` in the
sandbox is fine for a single parameter when hand requests are slow — its
recorded requests are evidence like your own.
