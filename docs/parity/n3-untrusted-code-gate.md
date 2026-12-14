# n3: target-supplied code gate

Row T59. Some calls fetch and run, or load, code that comes from the target
or a third party. The confirmation gate now always sends these calls to a
person. This settles the agent-command half of the ARTEX #1150 port, which
P16 left for a decision (`docs/parity/p16-upstream-delta.md`, "#1150 unsafe
loaders").

ARTEX was read for ideas only: the 0.7.2 changelog security entry and the
third-party-code-review skill. The classifier, the ledger, the routes and the
skill text are independent work with their own wording.

## Flags

**No flag.** The task asked for a built-in class that cannot be removed. The
change only makes the gate stricter, and the only thing that loosens it is
the org's audited trusted list. That list is empty by default.

**Behaviour change.** The following calls now pause for a person, even with
autonomous auto-approve, turbo or an allow rule:

- autonomous runs that clone, install or pull images;
- runs that execute a file downloaded earlier in the session.

## What counts

The classifier is `backend/app/services/agent/untrusted_code.py`,
`classify(tool_name, tool_args, ledger=, trusted=)`.

It reads every simple command that `shell_split.analyze` finds, so wrappers
(`sudo`, `env`, `timeout`, `xargs`), `bash -c`, `$(...)` and `find -exec`
are all covered. This applies to `sandbox_shell` and to
`execute_<binary>` tools.

For code-running tools it also checks the `code`, `script` and `source`
arguments, plus a custom `sandbox_script` tool's rendered script. That covers
`run_poc_python`, `run_custom_probe` and custom tools.

| Kind | Examples | Trusted list can exempt |
|---|---|---|
| `git_fetch` | `git clone/fetch/pull`, `git submodule add/update/init/foreach`, `clone --recurse-submodules`, `gh repo clone`, `hg clone/pull`, `svn checkout/export` | the remote (a named remote such as `origin` cannot be checked, so it always asks) |
| `package_install` | `pip`/`pip3`/`python -m pip` `install/download/wheel`, `pipx`, `uv pip/add/sync/tool install`, `poetry`, `pipenv`, `conda`/`mamba`, `npm i/install/ci/add/update/rebuild`, bare `yarn`, `yarn add`, `pnpm add/install`, `bun add/install`, `gem`, `bundle`, `cargo install/add`, `go install/get`, `composer` | the registry, when every spec is a plain registry name. `-r`, `-e`, local paths, archives, `--find-links` and a bare `npm install` (manifest) always ask. Every registry named, `--extra-index-url` included, must be trusted |
| `run_package` | `npx`, `bunx`, `uvx`, `pnpm/yarn dlx`, `npm exec/x`, `pipx run`, `uv tool run`, `go run pkg@version` | as above |
| `pipe_to_shell` | `curl/wget/fetch/... \| sh/bash/python/...` reading stdin, `bash <(curl ...)`, `sh -c "$(curl ...)"`, `source <(curl ...)` | never |
| `downloaded_exec` | running, sourcing, interpreting or `chmod +x`-ing a file from the ledger or downloaded earlier in the same line; `cat dl.sh \| sh`; a build tool or `./x` after `cd` into a downloaded directory; `docker build` of a downloaded context | never |
| `loader` | `pickle`/`dill`/`cloudpickle`/`joblib` loads, `from pickle import`, `shelve.open`, `dbm.open`, `marshal.loads`, `torch.load` (unless `weights_only=True`), `yaml.load` (unless a Safe or Base loader), `yaml.unsafe_load/full_load`, `allow_pickle=True`, `read_pickle`, `jsonpickle.decode`, `unserialize(` (PHP, Node), Ruby `Marshal.load`, `YAML.unsafe_load`, Java `ObjectInputStream`/`XMLDecoder`, .NET `BinaryFormatter`, all in inline code (`-c/-e/-r`, here-documents fed to Python) or a code tool. Also `java -jar/-cp` of a downloaded file | never |
| `container_image` | `docker/podman/nerdctl run/create/pull` (also `container run`, `image pull`), `compose up/pull/run/create/start/build`, `docker load/import`, `kubectl run --image` | the image (by repository; a tag or digest in the entry must match exactly) |
| `archive_extract` | `tar -x`/`unzip -d`/`7z x -o`/`cpio -i` into `/`, `/usr`, `/opt`, `/etc`, `/lib*`, `/boot`, `/root`, `/var/lib`, `/srv`, the home directory, or a `bin`, `.local`, `.config`, `.ssh`, `site-packages`, `node_modules`, cron, systemd or `profile.d` directory; `tar -P` | never |
| `unreadable` | a line `shell_split` could not read with confidence that contains an install, clone or loader keyword; `$PM install x` (the program is only known at run time); a check that raised or ran past the 2 s budget on a code-running tool | never |

**Origins are exact.** Each finding gives the URL, remote, package specs with
their registry, image, file (`./x.sh (from https://…)`) or the loader call
with its arguments. Data files named in that call are listed too.

## Session ledger (sandbox/tool-side signal)

**Table** `agent_untrusted_artifacts`: `AgentUntrustedArtifact` in
`models/agent_interception.py`, imported in `main.py`. Each row holds the
session, org, path, origin, source and `is_dir`. Rows are deleted with the
session (`session_purge._SESSION_ROW_MODELS`), and the in-memory copy goes in
`interception_store._purge_hook`.

**Store** (`interception_store.py`):

- `mark_untrusted(...)` updates memory and queues the database write on the
  approval-history writer thread, so it never blocks the gate.
- `untrusted_artifacts_sync(session, org)` and its async wrapper read the
  ledger. The first read per process loads from the database. If the
  database cannot be read, what this process recorded is used and the load
  is tried again next time. Entries of another org are ignored.

**Writers:**

- **The gate.** For every code-running call that a deny rule has not
  refused, `downloads_in` records what the line stores:
  - `curl -o/-O/--output-dir`, `wget -O/-P` or the URL's file name, and
    `> file` after a downloader;
  - `aria2c`, `axel`, `fetch`;
  - the destination directory of `git clone`, `gh repo clone`,
    `hg clone` and `svn checkout`;
  - `scp`/`rsync` from a remote;
  - `pip download -d`;
  - Python `urlretrieve(url, file)`;
  - the host directory of `wget -r`.

  It records at gate time, before the call runs. If the call is then denied,
  the entry is harmless.
- **`workspace_write_file(path, content, origin=…)`.** New optional
  argument. When the agent saves content that came from the target or a
  third party, the file under `artifacts/` is marked untrusted. The prompt's
  tool doc tells the agent to set it.

**Matching (`Ledger.lookup`):**

- an exact normalized path;
- the same basename when either path is relative (the working directory is
  unknown);
- any path under a recorded directory;
- a relative path whose first part is a recorded directory's name.

## Gate (`confirmation_service.gate`)

**Order.** The check runs after the interception rules, so a deny rule still
wins. It also runs only for calls that run a command or code. It is executed
in a worker thread with the 2 s rule budget.

**On a finding:**

- The decision becomes `confirm` and `person_only` is set, so no allow rule
  and no turbo apply.
- The `tool_confirmation_enabled=false` and read-only fast paths are skipped.
- The autonomous auto-approve branch never applies, whatever
  `AGENT_AUTONOMOUS_NEVER_AUTO_HUMAN` says.
- The risk becomes high, at least 60. A factor named
  `target-supplied code: …` is added, plus `reason_class` and `origins`,
  so the approval history keeps the class without a schema change.
- The confirm payload carries:
  - `reason_class: "target_supplied_code"`;
  - `untrusted: {class, label: "target-supplied code", origins: [{kind, label, origin, command, detail}]}`;
  - `ai_review_mode: "advisory"`;
  - a `message`;
  - a `skill_hint` naming the skill pack. When the request is denied or
    expires, the tool result also tells the agent not to fetch the same
    code another way.

**`ConfirmationStore.decide` refuses any non-human approval** of such a
request, whatever path reaches it: rule, turbo, system or model. Denials are
allowed. `PendingConfirmation` has new `reason_class` and `untrusted` fields,
which are shared between processes (G1).

**AI reviewer** (`approval_reviewer.review_and_decide`):

- On these requests it only recommends. The verdict is stored with
  `advisory: true` and nothing is decided.
- The recommendation is audited as `agent.confirmation_ai_recommend`.

**Trusted list.** It is read from the policy. An unreadable policy trusts
nothing, and so does an invalid stored list (`TrustedSources.from_config`).

**Always allow** refuses these requests with 422 ("approved one call at a
time"), in two places:

- the route checks the stored class;
- `derive_always_allow` also refuses anything `classify` flags.

## Approval card

- **API.** `GET /agent/confirmations` items now carry `reason_class` and
  `untrusted`.
- **Live event.** The `pending_confirmation` WebSocket event carries the
  same fields and the gate's message.
- **Agent page** (`frontend/src/app/agent/page.tsx`):
  - a red block shows "Reason: target-supplied code" with each kind and its
    exact origin;
  - it states that only a person can approve;
  - an advisory AI verdict reads as "AI reviewer recommends …";
  - "Always allow in this run" is disabled.

## Trusted sources (org allowlist)

**Routes:**

- `GET /agent/interception/trusted-sources` (analyst).
- `PUT /agent/interception/trusted-sources` (admin). It takes
  `{remotes, registries, images}` and is audited as
  `agent.trusted_sources_set` with the lists before and after.

**Storage.** The list is the agent-module key `untrusted_code_allowlist`.
The generic settings route refuses it and names the dedicated route
(`DEDICATED_AGENT_KEYS`). The default is empty.

**Entries** (`validate_allowlist`):

- At most 100 per list.
- Only a trailing `/*` wildcard.
- **Remotes** need a host and a path, for example `github.com/acme/*`.
  URLs and `git@host:path` are normalized.
- **Registries** are host names, optionally with a path.
- **Images** are normalized for Docker Hub (`alpine` becomes
  `docker.io/library/alpine`). A wildcard must name an organization, and a
  pinned tag or digest must match exactly.

**Settings UI.** The Interception Rules card has three text areas and a save
button. Its dry run also shows the target-supplied-code verdict.

## Skill pack

`backend/app/services/agent/skill_packs/third_party_code_review/SKILL.md`
is our own text. The agent loads it with `load_skill`. The `sandbox_shell`
tool doc and the gate's hint point to it.

**It covers:**

- what the gate asks for;
- whether the code is needed at all;
- fetching it without running it;
- what to read for each ecosystem: install hooks, build scripts, workflows,
  `.pth` files and safe loaders;
- pinning versions, commits, digests and SHA-256;
- a throwaway sandbox with no credentials and no egress beyond the test;
- what to put in the approval request;
- stop conditions: a denial is final, and so is not retrying another way.

## D1 gap: dry-run route

`POST /agent/interception/test` now reads rules as the gate does:

- Rules come from `interception_store.gate_rules(db, org, session)`, which
  holds invalid stored deny and confirm rules fail-closed. This applies to
  org rules and the session's rules alike.
- A `custom_tool_call` is rendered with `custom_tools.preview_for_call`
  (secrets masked; optional `target` in the body). Rules may match it as
  `custom:<name>`.

**The response adds:**

- `rendered_request`;
- `untrusted`, the same verdict the gate would give, with the session's
  ledger when `session_id` is given.

When `untrusted` is set and no rule denies, `action` becomes `confirm`.

## shell_split change

`SimpleCommand` gained `pipeline`, `stage`, `piped_in` and `redirects`, the
literal output redirections. A wrapped command keeps its wrapper's position.
This is purely additive, and existing matching is unchanged.

## Tests

**New file:** `backend/tests/test_n3_untrusted_code_gate.py`, 104 tests:

- detection per kind, through wrappers;
- exact origins;
- benign commands that must not fire;
- unreadable lines;
- code tools;
- the downloads parser;
- the ledger: lookup, write-through and reload, org isolation, purge;
- normalizers and allowlist validation;
- trusted-list exemptions;
- the gate:
  - person-only, with no policy, turbo, allow rule or autonomous path;
  - only a human approves;
  - the reviewer is advisory;
  - later use of downloads;
  - the workspace tool signal;
  - an unreadable policy;
  - a failing check;
- always-allow refusal;
- the shared record;
- the skill pack;
- the card fields in the API;
- the trusted-sources route and its audit;
- the dry run: fail-closed org and session rules, rendered custom tools.

**Existing tests:** none changed. The full suite (`backend/tests`,
`harness/tests`) passes unchanged.

## Left out on purpose

**The gate reads command text; it is a tripwire.** These are not seen:

- code that lives only in a file the command names (`make`, `npm test`, a
  script that clones);
- a loader renamed after import (`p = pickle; p.loads`);
- a downloader the parser does not know;
- an archive extracted into a relative path that is later added to `PATH`.

The skill pack states that the agent's duties apply regardless.

**Working directory is not tracked**, except for `cd` within one line.
Matching by basename is deliberately broad (it errs toward asking).

**The ledger records** downloads seen in command lines and files saved with
`workspace_write_file(origin=…)`. It does not record:

- files a probe or PoC writes from Python's `requests`;
- files a sandbox job leaves in its workspace snapshot.

**Not covered:**

- MCP servers (`mcp_connect`), which are already never-auto;
- browser downloads.
