File upload
- Send every file with the form parameter. First upload a normal file and find where it is served, with which type and name.
- Then change one thing at a time: ending, content type, first bytes, double ending, case, a path in the file name, a file inside a zip.
- What counts is how the file is served. HTML or SVG from the application's own site runs script in a visitor's browser; a script the server runs is code execution.
- For server code, use a file that prints a calculation only. Remove it afterwards if you can.
- Proof: the served file with the calculation's result or the active type. Control: a harmless file through the same way.
