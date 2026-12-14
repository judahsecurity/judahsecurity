"""Upstream #1376 port: MD5 and SHA-1 only for non-security purposes, and said so.

Prowl uses MD5 / SHA-1 for cache keys, short ids, token buckets and protocol
values (RFC 6455 accept keys, a signing hook's Content-MD5). None of those is
a security property, and each call passes ``usedforsecurity=False``. That
keeps FIPS-mode Python working and makes a new security use of a broken hash
stand out: this test fails on any ``hashlib.md5(...)`` / ``hashlib.sha1(...)``
/ ``hashlib.new("md5"|"sha1", ...)`` call (and ``from hashlib import md5``
aliases) without the keyword. Use SHA-256 for anything that must resist
collisions.

The check walks the AST of every Python file in the backend (app, tests,
probe sandbox, packages) and the harness.
"""

from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCAN = [ROOT / "backend", ROOT / "harness"]
SKIP_PARTS = {"node_modules", ".venv", "venv", "site-packages", "__pycache__"}
WEAK = {"md5", "sha1"}

# Files another work stream owns right now; each still has a bare call that
# that stream will fix. Do not add to this list: pass usedforsecurity=False.
PENDING = {
    "backend/app/services/agent/digest_compaction.py",
}


def _flagged(node: ast.Call, hashlib_names: set, direct: dict) -> str:
    func = node.func
    algo = ""
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) \
            and func.value.id in hashlib_names:
        if func.attr in WEAK:
            algo = func.attr
        elif func.attr == "new" and node.args and isinstance(node.args[0], ast.Constant) \
                and str(node.args[0].value).lower() in WEAK:
            algo = str(node.args[0].value).lower()
    elif isinstance(func, ast.Name) and func.id in direct:
        algo = direct[func.id]
    if not algo:
        return ""
    for kw in node.keywords:
        if kw.arg == "usedforsecurity" and isinstance(kw.value, ast.Constant) \
                and kw.value.value is False:
            return ""
    return algo


def violations_in(source: str, filename: str = "<src>") -> list[str]:
    tree = ast.parse(source, filename=filename)
    hashlib_names = {"hashlib"}
    direct: dict = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "hashlib":
                    hashlib_names.add(alias.asname or "hashlib")
        elif isinstance(node, ast.ImportFrom) and node.module == "hashlib":
            for alias in node.names:
                if alias.name in WEAK:
                    direct[alias.asname or alias.name] = alias.name
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            algo = _flagged(node, hashlib_names, direct)
            if algo:
                found.append(f"{filename}:{node.lineno}: {algo} without usedforsecurity=False")
    return found


def _files():
    for base in SCAN:
        for path in base.rglob("*.py"):
            if SKIP_PARTS & set(path.parts):
                continue
            yield path


def test_detector_flags_bare_and_aliased_calls():
    src = (
        "import hashlib\nimport hashlib as h\nfrom hashlib import md5, sha1 as s\n"
        "hashlib.md5(b'x')\nh.sha1(b'x')\nmd5(b'x')\ns(b'x')\nhashlib.new('MD5', b'x')\n"
        "hashlib.md5(b'x', usedforsecurity=False)\nhashlib.new('sha1', usedforsecurity=False)\n"
        "hashlib.sha256(b'x')\nhashlib.md5(b'x', usedforsecurity=True)\n"
    )
    lines = sorted(int(v.split(":")[1]) for v in violations_in(src))
    assert lines == [4, 5, 6, 7, 8, 12]


def test_no_bare_weak_hash_calls():
    found = []
    for path in _files():
        rel = path.relative_to(ROOT).as_posix()
        if rel in PENDING:
            continue
        try:
            source = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        try:
            found.extend(violations_in(source, rel))
        except SyntaxError:
            continue
    assert not found, "MD5/SHA-1 without usedforsecurity=False:\n" + "\n".join(found)
