# Code reachability (phase 1)

Does the application code use the vulnerable code a CVE describes? Phase 1
answers this statically and deterministically, for checkouts Judah can read.
It needs no list of customer languages: the lockfiles in each checkout say
which ecosystems are there. The approach follows the dependency playbook of
[Strix](https://github.com/usestrix/strix) (Apache-2.0): inventory, import
check, affected-function check, with evidence for every verdict.

## Setup

1. Put checkouts under `AGENT_SOURCE_ROOT`, as for source-aware Prowl
   ([SOURCE_AWARE_PROWL.md](SOURCE_AWARE_PROWL.md)).
2. Link each checkout to the assets that run it:
   `POST /api/v1/code-reachability/repos` with
   `{"name": "shop-api", "source_ref": "shop-api", "asset_ids": [12, 13]}`.
   `source_ref` is relative to the root; anything outside it is refused.
3. Analyze: `POST /api/v1/code-reachability/repos/{id}/analyze` (runs in the
   background; `GET /api/v1/code-reachability/repos` shows status, errors and
   verdict counts). Re-run after the code changes.

`trivy` must be on the backend (it is in `backend/Dockerfile`). Its
vulnerability database is downloaded on first use.

## How a verdict is reached

`backend/app/services/code_reachability.py`, per CVE and package:

1. **Inventory.** `trivy fs --list-all-pkgs` gives each lockfile's packages,
   whether each is a direct dependency, and the CVEs that match the pinned
   versions.
2. **Import check.** Application source files are searched for an import of
   the package, using the language's import syntax. Tests, `vendor`,
   `node_modules`, build output and hidden directories are excluded.
3. **Affected-function check.** When the advisory lists the vulnerable
   functions, files that import the package are searched for them. Oracle
   records the lists from OSV (`oracle.cves.affected_packages[].symbols`). The
   Go vulnerability database lists them for nearly every entry and RustSec for
   many; most other databases do not.
4. **Evidence check.** Every `file:line` is re-read from the checkout and must
   contain the recorded snippet, or it is dropped.

| Verdict | Meaning |
|---|---|
| `called` | Application code references a function the advisory lists |
| `imported` | Imported; the advisory lists no functions to look for |
| `not_reachable` | Imported, but no listed function is referenced |
| `not_applicable` | A dependency the lockfile marks direct that application code never imports |

No verdict is given where absence cannot be trusted:

- **Transitive dependencies:** the parent package's code is not in the
  checkout. Tracing through it is phase 2.
- **Unknown direct/transitive status:** for example a pinned
  `requirements.txt`, which `pip freeze` fills with transitive packages.
- **Ruby:** Bundler requires gems without an import line.
- **Java and Kotlin:** artifact names do not map to package names.
- **Python packages whose import name is not known:** the import names live
  in `PYTHON_IMPORT_NAMES`; add a package there to cover it.

Ecosystems: npm, yarn, pnpm and bun; pip, pipenv, poetry and uv; Go modules;
Cargo; Maven/Gradle and Bundler (imports only).

A checkout linked to an asset contributes to every open CVE finding on that
asset whose package it pins. With several checkouts, the strongest evidence of
use wins (`called` over `imported` over `not_reachable` over
`not_applicable`). When a package is upgraded so the CVE no longer matches,
the verdict is removed on the next run.

## What the verdict changes

- **Oracle:** the verdict is sent with the finding
  (`asset.signals.code_reachability`) and becomes one more evaluated
  condition, "the deployed application code uses the vulnerable code":
  `called` satisfies it, `not_reachable` and `not_applicable` do not, and
  `imported` leaves it unknown. It is a **contributing** condition, never a
  blocker, and it is added after Oracle assesses exploit paths. It moves the
  precondition part of OPES, but it never marks a finding "not exploitable":
  dynamic imports, reflection and framework wiring evade static search. A new
  verdict changes Oracle's context hash, and the finding is re-analyzed.
- **Analyst view:** the verdict sentence says what was found, with the
  call site. Break points add "Remove or guard the call at `file:line`" or
  "Remove the package from the manifest: application code never imports it".

## Phase 2

- Trace through the parent package for transitive dependencies.
- Find the affected functions when the advisory lists none (advisory text,
  fix commit), with a Prowl source-to-sink trace that turns `called` into
  reachable or not, and Strix-style evidence rules.
- Run govulncheck for Go modules, for a real call graph.
