---
name: server-side
description: Server-side injection and file access: SSRF, path traversal and file inclusion, XXE, template injection, command injection, deserialization and file upload.
classes: ssrf, lfi, xxe, ssti, rce, deserialization, file-upload
tools: http_request, blind_diff, browse
---
Prove the flaw, then stop: read one harmless file or one value, never data beyond that, never a shell.

1. SSRF: parameters holding URLs or hosts (`url`, `webhook`, `image`, `feed`, `callback`, import features). Point them at an in-scope URL you can recognise, then at `http://127.0.0.1:<port>/` and `http://169.254.169.254/latest/meta-data/` and compare with `blind_diff`. Content from the internal address, or a consistent difference in status or time, is the proof. Do not fetch credentials from metadata services: the instance id or a listing is enough.
2. Path traversal / file inclusion: file and template parameters with `../../../../etc/passwd`, encoded (`%2e%2e%2f`), doubled (`....//`) and Windows (`..\\..\\windows\\win.ini`) forms. Quote `root:x:0:0` or `[fonts]`.
3. XXE: XML bodies (and SVG or DOCX uploads) with an external entity reading `/etc/hostname` or `file:///etc/passwd`.
4. Template injection: `{{7*7}}`, `${7*7}`, `<%= 7*7 %>`, `#{7*7}` in reflected fields; `49` where the expression was is the proof. Identify the engine with a follow-up (`{{7*'7'}}`), and stop there.
5. Command injection: `;id`, `|id`, `` `id` ``, `$(id)` in fields passed to tools (ping, convert, filenames); `uid=` in the response, or `sleep 5` vs `sleep 0` with `blind_diff`.
6. File upload (writes allowed): an allowed type with a server-side extension (`.php`, `.jsp`, `.svg` with script) or a path in the name; show where it is served and whether it executes. Delete what you uploaded when the app lets you.
