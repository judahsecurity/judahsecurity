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
   When the database lists none, names are derived instead
   (`aegis-oracle/internal/modules/ingest/derived_symbols.go` and
   `names_from_text`), with their source kept:
   - **advisory text**: names in backticks that look like code
     (`` `_.template` ``, `` `FullLoader` ``), `name()` mentions, and prose
     such as "the full_load method";
   - **fix commit**: GitHub commits and pull requests the advisory links (up
     to three): names in the commit message, and functions defined on
     changed lines or named in hunk headers, test files excluded;
   - **Oracle's analysis**: names in its `affected_component` for the finding.

   Derived names can be incomplete (a fix may change an internal helper; prose
   may name one entry point). They can prove a call, never rule one out: a
   match gives `called`, no match leaves `imported` with a note of what was
   searched. A curated list, when there is one, is used alone.

   In JavaScript and Python a call only counts through the file's own import
   of the package: `_.template(` after `const _ = require('lodash')`, or
   `template(` after `import { template } from 'lodash'`. `json.load` in a
   file that also imports yaml is not a call of yaml's `load`.
4. **Evidence check.** Every `file:line` is re-read from the checkout and must
   contain the recorded snippet, or it is dropped.

| Verdict | Meaning |
|---|---|
| `called` | Application code references a function the advisory lists |
| `imported` | Imported; the advisory lists no functions to look for |
| `not_reachable` | Imported, but no listed function is referenced |
| `not_applicable` | A dependency the lockfile marks direct that application code never imports |

**Transitive dependencies.** trivy's dependency graph (`DependsOn`) gives
every direct dependency that pulls the package in, with the shortest chain
(`express@4.17.1 > body-parser@1.19.0 > qs@6.7.0`). A transitive package only
loads through those direct dependencies, so:

- if none of them is imported (under the same trust rules as a direct
  dependency), the package is `not_applicable`;
- if one is imported, there is no verdict yet: whether that dependency
  reaches the vulnerable code needs a trace through its own code (phase 2).
  The finding still records `introduced_by` and `dependency_path`, and the
  patch break point says which direct dependency to upgrade, or how to force
  the fixed version in that ecosystem (npm `overrides`, yarn `resolutions`,
  `pnpm.overrides`, Maven `<dependencyManagement>`, Gradle constraints,
  `go get`, `cargo update --precise` and so on).

No verdict is given where absence cannot be trusted:

- **Transitive dependencies without a graph:** some lockfiles (for example
  `go.mod` without a module cache) give trivy no `DependsOn`.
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

- Trace through the imported direct dependency for transitive packages it
  pulls in.
- A Prowl source-to-sink trace that turns `called` into reachable or not,
  with Strix-style evidence rules, and that finds affected functions where
  neither the advisory nor its fix names them.
- Run govulncheck for Go modules, for a real call graph.
