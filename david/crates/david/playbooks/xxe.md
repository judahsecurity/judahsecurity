XML external entities
- Look for XML bodies, SOAP, SAML, SVG, office documents (zip files of XML), and JSON endpoints that also accept application/xml.
- First define a normal entity and see whether it is filled in. Then an external one with {{callback_url}}, then a harmless file such as /etc/hostname.
- If nothing comes back, a parameter entity in the document type may still reach the callback server.
- Never nest entities to grow: that is denial of service.
- Proof: the file's line or the callback. Control: the same document with the entity declared and not used.
