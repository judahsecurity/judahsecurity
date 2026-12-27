Server-side template injection: input is compiled as part of a template instead of being passed to it as data.

Where: names and greetings, email and notification templates, invoices, PDFs, reports, previews, error pages that echo input. The result may appear on another page than the one that took the input.

Steps
1. Send a unique plain word and see where it comes back.
2. Send arithmetic on two random 4 or 5 digit factors, never 7*7 (49 occurs naturally). Try the syntaxes in turn: {{a*b}} (Jinja2, Twig, Nunjucks), ${a*b} (FreeMarker, Velocity, Mako, EL), <%= a*b %> (ERB, EJS), #{a*b} (Pug, older FreeMarker), {a*b} (Smarty), [[${a*b}]] (Thymeleaf). URL-encode them.
3. If one parses differently from plain text (an error, or missing characters), stay with that family.
4. {{a*'b'}} repeats the string in Jinja2 and multiplies in Twig.

Computed output is the whole proof. Do not go on to run commands, read files or walk object classes.

Proof: quote the product together with the page text around it, so the quote has at least 8 characters. Control: the same parameter with a plain word.

Not a finding: the expression echoed as you sent it, a 500 by itself, an engine name in an error. If the page evaluates it only in the browser (AngularJS, Vue), it is client-side template injection, a kind of XSS: check that the raw response already contains the product.
