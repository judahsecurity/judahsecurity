---
name: sqli
description: SQL and NoSQL injection in parameters, headers, cookies and JSON bodies, proved with errors, boolean or time differences.
classes: sqli, nosqli
tools: http_request, blind_diff, run_command
---
Test one parameter at a time and keep a clean baseline request for comparison.

1. Probe: append a single quote, a double quote, a backslash, and for NoSQL `{"$ne": null}` or `[$ne]=x`. A database error in the response (the passive signals will flag it) is strong evidence; quote the error text.
2. No error: test boolean conditions with `blind_diff`, baseline the original value and variants `' AND '1'='1` vs `' AND '1'='2` (and the numeric forms `1 AND 1=1` vs `1 AND 1=2`). A true variant like the baseline and a false variant that differs in every send is the proof.
3. Still nothing: time-based with `blind_diff` (`SLEEP(5)`, `pg_sleep(5)`, `WAITFOR DELAY '0:0:5'`) against a `SLEEP(0)` control. Only a difference in every send counts.
4. To confirm and identify the database, a targeted sqlmap run on that one parameter: `sqlmap -u '<url>' -p <param> --batch --level 2 --risk 1 --technique=BEUT --banner`. Never `--os-shell`, `--file-write` or `--dump-all`; extract at most the banner and current user.

Prove it with the requests and quotes: the error text, or the true/false pair and the text present in one and absent in the other. A 500 on a quote alone, without database text or a consistent boolean difference, is not a finding; record it as a fact and move on.

Also try parameters people forget: sort and order fields, `limit`/`offset`, JSON body values, cookies, and headers the app reads (`X-Forwarded-For` in logs, `Referer`).
