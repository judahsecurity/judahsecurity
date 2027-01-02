Template injection
- Suits any text of yours that is rendered: names in e-mails, invoices, error pages, previews, report titles.
- test_injection sends a calculation in the common template languages. A result instead of the text shows the template ran.
- Tell the engine by its differences, such as {{7*'7'}}: 7777777 in Jinja2, 49 in Twig. A result only in the browser is client-side and counts as XSS.
- To show impact, read one harmless value of the environment, not its secrets.
- Proof: the calculated number, large enough not to appear by chance. Control: the same characters without the calculation.
