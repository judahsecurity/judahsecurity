#!/usr/bin/env python3
"""Check a finding evidence bundle offline.

    python backend/scripts/verify_evidence_bundle.py finding-12-evidence.zip
    python backend/scripts/verify_evidence_bundle.py --sha256 <digest> finding-12-evidence.zip

Needs only this checkout and the file: no database, server, credentials or
network. It answers two separate questions:

1. Do the bundled files agree with their recorded hashes? Every snapshot is
   re-hashed, every file is checked against manifest.json, and request.http /
   response.http must render exactly from their snapshot.
2. Is this the exact archive the sender exported? Only --sha256 answers that,
   and only if the digest reached you through a channel you trust (the API
   returns it in the X-Bundle-SHA256 header).

A pass does not judge the finding, and without --sha256 it cannot show that
nothing was left out. Exit 0 = pass, 1 = a check failed, 2 = usage error.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path

_MODULE = Path(__file__).resolve().parents[1] / "app" / "services" / "agent" / "finding_evidence.py"


def _load_verifier():
    # Load the module by path: importing the app package would need its config.
    spec = importlib.util.spec_from_file_location("prowl_finding_evidence", _MODULE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.verify_bundle


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--sha256", default="", help="archive digest received from the sender")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    args = parser.parse_args(argv)
    try:
        data = args.bundle.read_bytes()
    except OSError as exc:
        print(f"cannot read {args.bundle}: {exc}", file=sys.stderr)
        return 2
    result = _load_verifier()(data, args.sha256)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"archive sha256: {result['archive_sha256']} ({len(data)} bytes)")
        print(f"sender digest: {result['digest']}"
              + ("" if args.sha256 else " (no --sha256 given; nothing ties this file to the sender)"))
        print(f"bindings checked: {result['bindings_checked']}")
        for problem in result["problems"]:
            print(f"FAIL {problem}")
        print(f"result: {'pass' if result['ok'] else 'FAIL'}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
