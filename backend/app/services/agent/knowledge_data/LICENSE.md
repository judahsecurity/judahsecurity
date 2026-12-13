# Knowledge data: sources, attribution and licences

The JSON files in this directory are generated data, not code. They are built
by `backend/scripts/build_knowledge_data.py` and read by
`app/services/agent/knowledge_lookup.py`. Each entry keeps only an id, a name,
a description cut to 300 characters, a link to the original page, and a few
short fields. Read the original page for the full text.

The licence of the rest of this repository does not apply to these files.
Each file is under the terms of its source, as set out below.

## attack_enterprise.json: MITRE ATT&CK Enterprise

Source: the MITRE CTI repository, `enterprise-attack/enterprise-attack.json`
(https://github.com/mitre/cti). Tactics, techniques and sub-techniques that are
not revoked or deprecated. The descriptions are shortened and have citations
and markup removed.

© The MITRE Corporation. This work is reproduced and distributed with the
permission of The MITRE Corporation.

MITRE ATT&CK® and ATT&CK® are registered trademarks of The MITRE Corporation.
Use is subject to the ATT&CK Terms of Use: https://attack.mitre.org/resources/legal-and-branding/terms-of-use/

## wstg.json: OWASP Web Security Testing Guide

Sources (https://github.com/OWASP/wstg):

- the stable release v4.2: the test id, title and "Test Objectives" of each
  test page under `document/4-Web_Application_Security_Testing/`
  (`version: "4.2"`);
- the current development checklist, `checklists/checklist.json` on `master`
  (`version: "latest"`). Its ids differ from v4.2 in places (for example,
  injection tests are `WSTG-INJT-*` there and `WSTG-INPV-*` in v4.2).

The OWASP Web Security Testing Guide is © the OWASP Foundation and the WSTG
contributors, licensed under the Creative Commons Attribution-ShareAlike 4.0
International licence (CC BY-SA 4.0): https://creativecommons.org/licenses/by-sa/4.0/

`wstg.json` is an adaptation of that work (selected fields, shortened and
reformatted). It is licensed under **CC BY-SA 4.0** as well. Any further
adaptation of this file must also be shared under CC BY-SA 4.0 with the same
attribution.

## Rebuilding

```
python -I backend/scripts/build_knowledge_data.py
```

The script downloads the sources into a temporary directory, parses them as
data only, and rewrites the two JSON files. It does not change this notice.
