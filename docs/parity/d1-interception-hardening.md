# d1: interception hardening

Depth phase on the Prowl approval gate. It closes six gaps found after
phase 1 and sec1 (`docs/parity/sec1-review-fixes.md`). Rows: T27, T28, T53,
T26, T32 and P23. ARTEX was read for ideas only. The shell splitter, the
denylist and the risk signals are independent Python code with their own
wording.

## Flags

- **`AGENT_AUTONOMOUS_NEVER_AUTO_HUMAN`** (default **on**). See T53 below.
  It is the only new setting.
- Everything else tightens existing checks and has no flag. That is on
  purpose: these changes only make the gate stricter, never looser.

## T27: compound and wrapped commands (argv rules)

**New module:** `backend/app/services/agent/shell_split.py`. `bashlex` is not
installed, so this is our own conservative tokenizer and walker.
`analyze(command)` lists every simple command a line may run, and says whether
that list is *confident*.

**What it models:**

- **Separators:** `;`, `&&`, `||`, `|`, `|&`, `&`, newlines, `( )` and `{ }`.
- **Reserved words:** the `if`/`while`/`until`/`for` words.
- **Quoting:** single and double quotes, `$'…'`, backslashes and line
  continuations.
- **Substitutions:** `$(…)`, backticks, arithmetic `$((…))`, and `<(…)`/`>(…)`.
  This also covers substitutions inside double quotes and in unquoted
  here-documents.
- **Redirections, here-strings and here-documents.** A literal here-document
  or here-string fed to a shell is parsed as a script.
- **`VAR=val` prefixes.**
- **Wrappers:** `sudo`, `doas`, `pkexec`, `runuser`, `env` (also `-S`),
  `nice`, `ionice`, `nohup`, `setsid`, `time`, `command`, `builtin`, `exec`,
  `timeout`, `stdbuf`, `xargs`, `chroot`, `strace`, `ltrace`, `unbuffer`,
  `proxychains`, `torsocks`, `busybox`, `flock`, `watch`, `parallel`, `ssh`
  (the remote command) and `su -c`.
  - Both the wrapper and the command it runs are listed.
  - If a wrapper has an option we don't know (it might take a value), every
    later word is also tried as the program.
- **Payloads run by a shell:** `sh/bash/zsh/dash/ksh -c`, `eval`, and
  `find -exec/-execdir/-ok/-okdir … ;|+`.

**When a line is not confident:**

- the program name is built at run time (`$CMD`, a glob);
- a shell reads its script from a pipe (`curl … | sh`) or a file
  (`bash x.sh`, `sh < x`);
- a `-c`/`eval` payload is built at run time;
- the line has a construct we don't model (`case`, `source`, `alias`, `trap`);
- quotes or substitutions are left unterminated;
- payloads are nested more than 4 deep;
- the input is over 64 KiB or contains more than 400 commands.

**Matching** (`interception_rules.evaluate`):

- **Deny/confirm argv rules** match if *any* listed command starts with the
  rule's tokens.
  - A rule is a *possible* match when the line is not confident, or when a
    compared word expands only at run time (`git $SUB`).
  - A possible confirm holds the call.
  - A possible deny becomes a **confirm**, with the rule id and the name
    suffix "(possible match …)". No allow rule outranks it.
- **Allow argv rules** match only when the line is confident and *every*
  listed command is matched exactly by an enabled allow argv rule for the
  tool. Several rules together may cover the line: `ls && git status` needs
  allow `ls` and allow `git status`.
  - A wrapped command needs both: `sudo ls` needs allow `sudo` and allow
    `ls`.
  - Never-auto and custom tools still ignore allow rules (sec1).
- `simple_argv` stays strict. It is used only to derive "always allow".

**Documented limits** (neither matched nor marked unknown):

- code run by non-shell interpreters: `python -c`, `perl -e`,
  `awk 'system()'`;
- functions and aliases defined earlier in the same line;
- tools that run commands from their own config: `make`, git hooks.

The T28 denylist keeps these programs out of always-allow rules instead.

## T28: always-allow denylist

- **Where:** `ALWAYS_ALLOW_DENYLIST` and `ALWAYS_ALLOW_DENY_PREFIXES` in
  `interception_rules.py`. They live in code, with no setting.
- **What the list covers:**
  - shells and interpreters;
  - launchers and wrappers: `env`, `find`, `xargs`, `make`, `awk`, `sed`, …;
  - editors and pagers;
  - transfer and remote tools: `ssh`, `scp`, `rsync`, `socat`, `nc`,
    `telnet`, `curl`, `wget`;
  - archivers;
  - package managers;
  - version control: `git`, `hg`, `svn`;
  - containers, orchestration and IaC;
  - destructive or system-changing commands: `rm`, `dd`, `mkfs*`, `shred`,
    `chmod`, `chown`, `truncate`, `mv`, `cp`, `ln`, `tee`, `systemctl`,
    `iptables`, `mount`, `crontab`, …;
  - privilege tools: `sudo`, `su`, `doas`, `pkexec`, `setcap`;
  - database shells;
  - active scanners and exploit tools: `nmap`, `masscan`, `naabu`, `sqlmap`,
    `nuclei`, `ffuf`, `hydra`, `msf*`, `impacket-*`, `nxc`, `hashcat`, ….
- **Name normalization** (`program_key`):
  - basename, in lower case;
  - one launcher extension removed (`.exe`, `.py`, `.sh`, …);
  - a trailing version removed (`python3.11` → `python`, `pip3`, `php8.2`,
    `gcc-12`);
  - `mkfs.*` → `mkfs`.
- **`derive_always_allow` refuses:**
  - any line in which *some* command names a listed program, wrappers
    included;
  - `execute_<binary>` tools whose binary is listed, whatever their args;
  - compound lines, as before.
- **Stored always-allow rules** (origin `always_allow`) that name a listed
  program are ignored when rules are evaluated, with a warning in the log.
  This applies to an argv rule on the program and to a tool rule on
  `execute_<program>`. The stored rows are not deleted.
- **Manual allow rules** an admin writes are not checked against the list.
  Writing one is an explicit admin decision, the same as a policy `auto`.

## T53: autonomous mode and never-auto tools

The autonomous auto-approve branch of `gate` (with
`agent_autonomous_auto_approve` on) no longer approves these calls:

- `NEVER_AUTO_TOOLS` and `NEVER_AUTO_PREFIXES` tools;
- `custom_tool_call` / `custom:<name>`.

The request stays pending. A person decides it (`decided_by_kind=human`), or
the AI reviewer does (`model`) where the org enabled it and the tool is
eligible. It is never decided as `system`.

The branch also never answers a request raised because the policy or the
session rules could not be read (T26).

**Behaviour change:** autonomous runs now **pause** at those tools, for
example `execute_masscan`, `mcp_call`, `run_poc_python` or a custom tool, when
the org's policy says confirm. Set `AGENT_AUTONOMOUS_NEVER_AUTO_HUMAN=false`
to get the previous behaviour back.

An explicit admin policy entry `custom:<name>: auto` still runs that tool
unattended. The gate decides it as `auto` before the autonomous branch.

## T26: fail closed

- **Invalid stored rules.** At evaluation, a stored deny or confirm rule that
  no longer validates becomes a match-all rule for its `tool` pattern:
  `parse_rules(..., fail_closed=True)` via `rules_for`.
  - An invalid deny rule denies every call of that tool.
  - An invalid confirm rule asks for every call, with priority 1000 and
    origin `fail_closed`.
  - Invalid allow rules, disabled rules and unreadable entries are dropped.
    Dropping them only ever removes approvals.
  - The list and edit routes still skip invalid rules. The fail-closed rule
    is therefore never shown or saved back.
  - `mcp_direct_guard` uses `rules_for`, so it gets the same behaviour.
- **Session controls unreadable.** `session_controls` returns the last value
  read for that session, however old. With nothing cached it returns
  `unknown: True`. The gate then:
  - sends every tool that is not read-only to a person (a confirm, so no AI
    review);
  - skips turbo, allow rules and autonomous approval.
- **Org policy unreadable.** `_load_policy` raising no longer stops the gate.
  Read-only tools run. Every other tool goes to a person in the same way
  (no rules, turbo, autonomous approval or AI review).
- **Rules of Engagement unreadable.** This counts as "requires confirmation",
  so turbo never answers for it.
- **Per-rule timeout.** A confirm rule can set `timeout_s` (10 to 86400) and
  `timeout_action`. The confirmation store already supports a deadline per
  request, so a matching confirm rule sets the request's `timeout_seconds`.
  - When the deadline passes, the request expires and the call is denied.
  - `deny` is the only accepted `timeout_action`. `allow` is refused with a
    message: an unanswered request is never allowed.
  - `timeout_s` on a deny or allow rule is refused.
  - The org rules card shows a timeout field for confirm rules.

## T32: risk signals

`risk_score` adds these signals. "Any text" means the command or script plus
the canonical arguments, which include a custom tool's rendered request.

| Signal | Points | Where it looks |
|---|---|---|
| Reverse shell: `/dev/tcp`, `nc -e/-c`, `bash -i >&`, `socat … exec:`, `pty.spawn(`, `os.dup2(`, `mkfifo … nc` | 50 | any text |
| Download and run: `curl\|wget … \| sh/python…`, `sh <(curl …)`, `source <(curl …)` | 50 | any text |
| Exfiltration: `curl -d/--data*/-F/--form/-T`, `wget --post-file/--post-data`, `scp`/`rsync` to `host:`, `sftp`, `socat`, `nc host port` | 30 | shell line |
| Secret paths: `/etc/shadow`, `~/.ssh/`, `id_rsa` and similar, `authorized_keys`, `.aws/credentials`, `.kube/config`, `.docker/config.json`, `.git-credentials`, `.netrc`, `.pgpass`, `/proc/self/environ`, k8s service-account secrets, `.env` | 30 | any text |
| Privilege: `sudo`/`su`/`doas`/`pkexec`, `chmod 777` / setuid / `+s`, `setcap`, `chown root`, `usermod … sudo/wheel` | 30 | shell line |
| File writes: `>`/`>>` to a file (not `/dev/null` or an fd), `tee`, `dd of=` | 10 | shell line |
| … to a system, credential or startup file | +20 | shell line |
| Shell line not fully read (T27) | 10 | shell line |

**Changes to existing scoring:**

- `destructive` also matches `shred`, `wipefs` and `dd … of=/dev/`.
- "compound shell command" now means a real list, pipe or substitution. A
  plain redirect or `2>&1` no longer counts.
- A custom tool call starts at +20.

**Levels:** low < 30 ≤ medium < 60 ≤ high. Medium used to start at 35.

**Calibration:**

- A code-running tool starts at 40 (medium).
- One reverse-shell or download-and-run signal makes any tool high.
- Exfiltration, a secret path or a privilege change makes a code-running tool
  high.
- A plain file write stays medium.

## P23: custom tools judged by what they send or run

**New helpers** in `custom_tools.py`:

- `render_preview(row, params, target)` returns, with every secret masked as
  `[secret]`:
  - for an `http` tool: `{kind: http, method, url, headers, body}`;
  - for a `sandbox_script` tool: `{kind: sandbox_script, script}`, the script
    with its inputs.
- Without a target, `{{target}}` stays visible as `https://{{target}}`.
- `preview_for_call(...)` is the blocking wrapper the gate uses.

**Gate.** For `custom_tool_call`:

- It renders the preview in a worker thread. It uses the run's
  `current_seed_target` and the specialist.
- Rules evaluate `{…tool_args, rendered_request}`.
- A rule may name the tool as `custom:<name>` as well as `custom_tool_call`.
- The risk score is computed on the same rendered arguments.
- The approval request shows `rendered_request`, so the approver sees the
  real URL, headers and body, or the script.
- Secrets are masked before rules see them, so a string or regex rule cannot
  be used to probe a stored secret value.

**Test endpoint** (`POST /agent/custom-tools/{id}/test`):

- The same rendered request goes through the org's rules (fail-closed) and
  the risk score.
- A deny rule refuses the test with **403**. The detail includes the rule,
  the risk and the rendered request. The refusal is audited as `denied`.
- Otherwise the result carries
  `interception: {action, rule, risk, rendered_request}`. The admin running
  the test is the person a confirm rule asks for.

## Tests

**New file:** `backend/tests/test_d1_interception_hardening.py`, 184 tests.

- T27: bypasses, possible matches, misses, allow coverage and the gate.
- T28: normalization, the denylist, refused derivations and ignored legacy
  rules.
- T53: autonomous mode and the flag.
- T26: fail-closed rules, cached and unknown session controls, policy and RoE
  read failures, and per-rule timeouts.
- T32: one test per signal, benign commands and levels.
- P23: the preview, the gate and the test endpoint.

**Existing tests updated** because their expectation legitimately changed:

- `test_interception_rules.py::test_argv_rule_is_an_exact_prefix_and_flags_are_not_skipped`:
  `git push | cat` now matches a confirm `git push` rule.
- `test_interception_rules.py::test_always_allow_derives_a_narrow_argv_rule`:
  `git` is on the denylist, so the test uses `openssl s_client`.
- `test_interception_routes.py::test_always_allow_approves_and_covers_only_similar_calls`
  and `…_refuses_protected_tools_and_org_scope_needs_admin`: these used
  `execute_nmap`, which is now refused with 422 (asserted). They now use
  `execute_tlsx`.
- `test_approval_reviewer.py` (2 tests), `test_confirmation_policy_default.py`
  (2 tests) and `test_g3_bbot_agent_tool.py` (1 test): these relied on the
  test database being unreachable, which made session controls read as
  "none". Unreadable controls now ask a person, so these tests stub
  `session_controls` explicitly.

## Left out on purpose

- **Manual allow rules** are not checked against the denylist (see T28).
- **Non-shell interpreter payloads** (`python -c`, `perl -e`, `awk`) are not
  analyzed. They are listed as limits in `shell_split.py`.
- **Timeout actions other than deny.** A timeout that allows the call would
  open a path around the person, so it is refused.
- **The dry-run route** `POST /agent/interception/test` evaluates the stored
  rules as they are listed (invalid ones skipped). It does not render custom
  tool calls. The gate and the custom tool test endpoint do both.
