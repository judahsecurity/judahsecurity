"""Which HTTP methods an agent run may send to in-scope hosts.

Scope (which hosts) is enforced separately by assessment_scope. Within scope:

* GET, HEAD and OPTIONS are always allowed.
* POST, PUT and PATCH are allowed on any in-scope path. Write-based bugs
  (injection in bodies, stored XSS, CSRF, mass assignment, races, IDOR on
  writes) cannot be found otherwise.
* DELETE is allowed only on a path under one the run itself wrote to, e.g.
  ``DELETE /api/items/42`` after ``POST /api/items``. That lets a test clean
  up what it created without letting the agent delete existing records.
* Anything else (TRACE, CONNECT, custom verbs) is refused.

probe_sandbox/egress.py carries a copy of this rule for the probe runner,
which runs in its own container without the backend package.
"""

from __future__ import annotations

from typing import Iterable, Tuple
from urllib.parse import urlsplit

READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
WRITE_METHODS = frozenset({"POST", "PUT", "PATCH"})


def request_path(url_or_path: str) -> str:
    value = str(url_or_path or "/")
    if "://" not in value:
        value = "http://x" + (value if value.startswith("/") else "/" + value)
    return urlsplit(value).path or "/"


def is_under(path: str, parent: str) -> bool:
    """True when ``path`` is strictly below ``parent`` (never the root)."""
    parent = (parent or "").rstrip("/")
    return bool(parent) and path.startswith(parent + "/") and len(path) > len(parent) + 1


def delete_permitted(path: str, written: Iterable[str]) -> bool:
    return any(is_under(path, prior) for prior in written or ())


def method_permitted(method: str, url_or_path: str, written: Iterable[str]) -> Tuple[bool, str]:
    method = str(method or "GET").upper().strip()
    path = request_path(url_or_path)
    if method in READ_METHODS or method in WRITE_METHODS:
        return True, ""
    if method == "DELETE":
        if delete_permitted(path, written):
            return True, ""
        return False, (f"DELETE {path} is refused: DELETE is only allowed on objects this run "
                       "created, under a path it wrote to with POST/PUT/PATCH")
    return False, f"{method} is not an assessment method"


def cleanup_permitted(cleanup_url: str, action_url: str) -> bool:
    """A test's cleanup DELETE must target what that test's own write created."""
    return is_under(request_path(cleanup_url.replace("__PROWL_NONCE__", "x")), request_path(action_url))
