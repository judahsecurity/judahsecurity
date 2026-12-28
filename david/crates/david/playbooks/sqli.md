SQL injection
- Start with test_injection on each parameter that looks something up: ids, search, filter, sort, category, cookies and headers the page reads. It tries numbers, strings and brackets by itself.
- sort and order parameters take a column name, not a value: a quote may do nothing there. Compare a real column, a made-up column and a CASE expression with try_values.
- A login form: a condition that is always true in the user field may pass it. Use it once, then save_identity to show whose session came back.
- Nothing visible: test_delay with one sleep per query. An error page alone shows a weakness only if the text names the database.
- Proof: quote the database error or the row that only the injected query returns. Control: the same request with a normal value. Read one row at most.
