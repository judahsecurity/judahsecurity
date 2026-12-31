---
name: content-discovery
description: Find endpoints the site does not link, by a calibrated guess of common paths.
needs_sandbox: false
---
Much of an attack surface is never linked: old admin pages, backups, API
versions, debug and status endpoints, `.git` and `.env` files. Find them before
testing them.

## Prefer what is named
First exhaust what the site tells you: `list_endpoints` shows every path named
in its pages and scripts, and a `sweep_endpoints` run tries the untouched read
ones in one step. Guessing is for what remains.

## Guessing cleanly
`discover_paths` requests a built-in list of common names under a base URL. It
calibrates first against a path that cannot exist, so a site that answers 200 to
everything (a catch-all or SPA) is not read as a field of hits; only answers
that differ from that baseline are reported, and each is added to the endpoint
map. It is read-only and records each hit. Run it once per area (site root, each
API base) rather than repeatedly.

## After a hit
A discovered path is an endpoint like any other — test it for the weaknesses its
nature suggests, and feed what it reveals back to the planner as a fact. An
exposed source file, backup or secret is itself a finding; reproduce and record
it with a control (a neighbouring path that does not exist).
