Cross-site scripting
- Send a unique word first and find every place it comes back: text, attribute, script, URL. The place decides the payload. Try which of < > " ' ` survive with one request.
- In an attribute, close it and add an event handler; in script, close the string; in a link, try a javascript: address.
- Refused by a filter: try_variants finds an encoding that passes. Then try_values with through shows which characters survive.
- Stored: look at every page that shows the value, also an administrator's view, exports and e-mails.
- DOM: map_javascript shows where the URL, its fragment or stored data goes into the page. Test it with open_in_browser; the response does not show it.
- Proof: the payload unescaped in an HTML page, or a browser visit where script ran. Control: harmless text in the same place. JSON or text/plain answers are no XSS.
- If a Content-Security-Policy stops the script, say so and lower the severity.
