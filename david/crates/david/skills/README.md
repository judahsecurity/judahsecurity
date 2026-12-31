# Worker skills

Each `.md` file here is a skill: a short playbook a worker can load by name
while it carries out an intent. A skill is guidance, not a tool — it says what
to try for a kind of testing, how to prove it harmlessly, and what not to
mistake for a finding.

A file begins with front matter between `---` lines:

```
---
name: access-control
description: One line shown in the worker's index.
needs_sandbox: false
---
```

`name` is how the skill is loaded (`load_skill`). `description` is the one line
the index shows. `needs_sandbox` hides the skill when the run has no sandbox.
The body is Markdown. These are embedded into the binary at build time; an
operator can add more with `--skills-dir`.

These are written for Judah's David and owe nothing to any other tool.
