XSLT injection: input reaches a stylesheet that the server runs.

Where: report, invoice, export and feed rendering; parameters named style, xsl, template, sort or format; XML uploads with a stylesheet; values placed inside a server-side stylesheet.

Steps
1. Find out what is accepted: a whole stylesheet, a fragment, or an expression inside a select attribute. A parser error that mentions xsl or a stylesheet is a lead.
2. Show that it runs, with arithmetic on two random 4 or 5 digit factors: <xsl:value-of select="A * B"/>. A whole stylesheet needs
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="/">...</xsl:template></xsl:stylesheet>
3. Identify the processor: system-property('xsl:vendor') and system-property('xsl:version'). libxslt is usual for PHP and Python, Xalan or Saxon for Java, Microsoft for .NET.
4. Stop there, or show reach with one harmless read: document('') returns the stylesheet itself, and document('file:///etc/hostname') a non-sensitive file (it is not XML, so an error that names its content also counts). Do not call extension functions that run code, and do not read secrets.

URL-encode the stylesheet, including + and &.

Proof: quote the product or vendor string with the text around it, at least 8 characters. Control: the same request with a stylesheet that prints a plain word.

Severity: running a stylesheet you supply is medium when document() and extensions are blocked, high when it reads a file or fetches a URL. If the feature is meant to take the user's own stylesheet and is properly restricted, it is info at most.

Not a finding: the stylesheet echoed back as text, or an XML parse error alone. External entities in the XML itself are XXE, a separate class.
