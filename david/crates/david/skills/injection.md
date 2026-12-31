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
  bound. A timing form confirms blind cases: a short delay you asked for and a
  matching control that asks for none. Keep any delay small.
- **OS command:** a blind callback is cleanest — put a harmless marker after a
  callback address and see whether the server runs it (see blind-and-callbacks).
  Never run a destructive command or anything that could remove data.
- **Template (SSTI):** send an arithmetic expression the template language
  would evaluate (a small sum) and look for the result, with a control that is
  the literal text. A result that is the sum, not the text, is evaluation.

## Prove it
Cite the request whose response shows the controlled behaviour and a control
request with a harmless value whose response does not. Read one record to show
reach if you must; do not dump tables, and change nothing. `sqlmap` in the
sandbox is fine for a single parameter when hand requests are slow — its
recorded requests are evidence like your own.
