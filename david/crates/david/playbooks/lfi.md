Reading files outside the intended folder
- Look for file, path, page, template, lang, download and attachment names, in archives and uploads too.
- Go up with ../ to a file every system has, such as /etc/passwd or win.ini. Then try it encoded once and twice, with ....//, with an absolute path, and with a null byte before an expected ending (%2500 if the value is decoded twice).
- A rule on the ending or the beginning may check another form of the value than the one that is opened.
- Reading source and configuration of the application shows more than system files do. Stop at the first secret and do not use it elsewhere.
- Proof: a line only that file holds. Control: a file name that does not exist.
