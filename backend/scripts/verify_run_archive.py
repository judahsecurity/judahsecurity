#!/usr/bin/env python3
"""Verify a Prowl run archive package without a database.

Usage:
    python backend/scripts/verify_run_archive.py PACKAGE.tar.gz \
        [--sha256 HEX] [--manifest-sha256 HEX] [--json]

Checks every file against the manifest's SHA-256 and size, refuses links,
unsafe paths, duplicates and files the manifest does not list, and (when
given) compares the package and manifest digests recorded by Prowl
(``GET /api/v1/agent/archives`` shows both). Exit code 0 = valid, 1 = invalid,
2 = usage error.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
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
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    args = parser.parse_args(argv)
    if not Path(args.package).is_file():
        print(f"error: {args.package} is not a file", file=sys.stderr)
        return 2
    pkg = _load_package_module()
    try:
        result = pkg.verify_package(args.package, expect_sha256=args.sha256,
                                    expect_manifest_sha256=args.manifest_sha256)
    except pkg.ArchiveError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}))
        else:
            print(f"INVALID: {exc}")
        return 1
    if args.json:
        print(json.dumps(result, indent=1))
    else:
        print(f"OK: session {result['session_id']} (org {result['organization_id']}), "
              f"{result['files']} files, {result['bytes']} bytes")
        print(f"package sha256  {result['sha256']}")
        print(f"manifest sha256 {result['manifest_sha256']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
