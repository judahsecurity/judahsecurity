#!/usr/bin/env python3
"""Verify a Prowl run archive package without a database.

Usage:
    python -I backend/scripts/verify_run_archive.py PACKAGE.tar.gz \
        [--public-key FILE_OR_BASE64]... [--key-history FILE] [--hmac-secret-env VAR] \
        [--require-signature] \
        [--sha256 HEX] [--manifest-sha256 HEX] [--json]

Checks every file against the manifest's SHA-256 and size, refuses links,
unsafe paths, duplicates and files the manifest does not list, and (when
given) compares the package and manifest digests recorded by Prowl
(``GET /api/v1/agent/archives`` shows both).

Signature checks (``manifest.sig.json``):

* ``--public-key``: the Ed25519 public key from
  ``GET /api/v1/agent/archives/signing-key`` (a PEM file, a file holding the
  base64 raw key, or the base64 itself). The package must carry a valid
  Ed25519 signature by exactly that key. Needs the ``cryptography`` package.
  Repeat it to accept any of several keys.
* ``--key-history FILE``: a key history (the JSON of
  ``GET /api/v1/agent/archives/signing-key``, or the file written by
  ``scripts/rekey.py --export-key-history``). Packages signed with a
  ``SECRET_KEY`` that has since been rotated verify against the key named by
  their signature's ``key_id``.
* ``--hmac-secret-env VAR``: read the platform ``SECRET_KEY`` from the
  environment variable ``VAR`` and check the HMAC-SHA256 signature. The
  variable may hold a comma-separated list (current and previous keys).
* ``--require-signature``: fail unless at least one of the above was checked
  and valid.

With a key, a forged package whose manifest is internally consistent fails:
nobody without the secret can sign the new manifest. Without a key and
without recorded digests, the tool can only check internal consistency, and
says so. Exit code 0 = valid, 1 = invalid, 2 = usage error.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys
from pathlib import Path


def _load_package_module():
    # Load the format module by path: no application settings or database.
    path = Path(__file__).resolve().parents[1] / "app" / "services" / "agent" / "run_archive_package.py"
    spec = importlib.util.spec_from_file_location("prowl_run_archive_package", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Verify a Prowl run archive package.")
    parser.add_argument("package")
    parser.add_argument("--sha256", help="expected package SHA-256")
    parser.add_argument("--manifest-sha256", help="expected manifest SHA-256")
    parser.add_argument("--public-key", action="append", default=[],
                        help="Ed25519 public key: PEM/base64 file, or base64 (repeatable)")
    parser.add_argument("--key-history", metavar="FILE",
                        help="JSON key history (signing-key endpoint or rekey.py export)")
    parser.add_argument("--hmac-secret-env", metavar="VAR",
                        help="environment variable holding the platform SECRET_KEY")
    parser.add_argument("--require-signature", action="store_true",
                        help="fail unless a supplied key verified the signature")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    args = parser.parse_args(argv)
    if not Path(args.package).is_file():
        print(f"error: {args.package} is not a file", file=sys.stderr)
        return 2
    pkg = _load_package_module()
    public_keys: list = []
    hmac_keys: list = []
    try:
        for value in args.public_key:
            source = Path(value)
            text = source.read_text(encoding="utf-8") if source.is_file() else value
            public_keys.append(pkg.load_public_key(text))
        if args.key_history:
            history, _ids = pkg.load_key_history(Path(args.key_history).read_text(encoding="utf-8"))
            public_keys.extend(k for k in history if k not in public_keys)
        if args.hmac_secret_env:
            secrets = [s.strip() for s in os.environ.get(args.hmac_secret_env, "").split(",") if s.strip()]
            if not secrets:
                raise pkg.ArchiveError(f"environment variable {args.hmac_secret_env} is empty")
            hmac_keys = [pkg.derive_hmac_key(secret) for secret in secrets]
    except (pkg.ArchiveError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.require_signature and not public_keys and not hmac_keys:
        print("error: --require-signature needs --public-key, --key-history or --hmac-secret-env",
              file=sys.stderr)
        return 2
    try:
        result = pkg.verify_package(args.package, expect_sha256=args.sha256,
                                    expect_manifest_sha256=args.manifest_sha256,
                                    hmac_keys=hmac_keys, public_keys=public_keys,
                                    strict_signature=True)
    except pkg.ArchiveError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}))
        else:
            print(f"INVALID: {exc}")
        return 1
    signature = result["signature"]
    checked = [m for m in ("hmac", "ed25519") if signature[m] == "valid"]
    result["authenticated"] = bool(checked or args.sha256 or args.manifest_sha256)
    if not result["authenticated"]:
        result["warning"] = ("internally consistent only: pass --public-key (or a recorded "
                             "--sha256/--manifest-sha256) to detect a re-built forgery")
    if args.json:
        print(json.dumps(result, indent=1))
    else:
        print(f"OK: session {result['session_id']} (org {result['organization_id']}), "
              f"{result['files']} files, {result['bytes']} bytes")
        print(f"package sha256  {result['sha256']}")
        print(f"manifest sha256 {result['manifest_sha256']}")
        if checked:
            print("signature       " + ", ".join(f"{m} valid" for m in checked))
        elif signature["present"]:
            print("signature       present, not checked (no key given)")
        else:
            print("signature       none")
        if result.get("warning"):
            print(f"WARNING: {result['warning']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
