---
name: files-and-paths
description: Path traversal, local file read, and upload handling, shown with harmless markers.
needs_sandbox: false
---
Anywhere the app turns input into a file path or stores a file you send is worth
testing. Use harmless markers and change nothing that others rely on.

## Reading files
- A parameter that names a file, template, page, report or language can often be
  pointed elsewhere with `../` sequences or an absolute path. Confirm by reading
  a file whose content you can recognise and that proves reach — an app config
  with a key, not a system file for its own sake — and control with the normal
  value, which returns the normal content.
- A file read is a chain: what you read may hold a key, a password or an
  internal address that opens the next step. Record such a fact with `gives`.

## Uploads
Send every upload with the `form` parameter, never a typed body.
- Where does the file land, and is it served back? If the server runs it (a
  script in a web root) or a browser renders it (HTML, SVG), that is the risk —
  show it with a harmless marker file, not a working payload.
- Try a name the server may mishandle: `x.php.png`, a double extension, a
  content type that disagrees with the bytes, a `../` in the stored name, a zip
  whose entry escapes its folder. Use a new file name so extraction cannot
  overwrite something real.

## Proof
Cite the request that read the file or stored and then served it, quote the
recognisable marker, and control with the harmless equivalent.
