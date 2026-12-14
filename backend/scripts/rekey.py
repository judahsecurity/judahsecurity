#!/usr/bin/env python3
"""Re-encrypt stored secrets and evidence with the current SECRET_KEY.

Run after a key rotation (DEPLOYMENT.md, "Key rotation"): the backend runs
with the new ``SECRET_KEY`` and the old key in ``SECRET_KEY_PREVIOUS``.

    docker exec asm_backend python scripts/rekey.py --dry-run
    docker exec asm_backend python scripts/rekey.py
    docker exec asm_backend python scripts/rekey.py --resign-archives
    docker exec asm_backend python scripts/rekey.py --export-key-history keys.json

Options:

* ``--dry-run``: count what is still on a previous key; write nothing.
* ``--targets a,b``: limit to some of fernet_columns, pentest_auth,
  session_credentials, finding_replay, evidence, archives.
* ``--batch-size N``: rows per database transaction (default 200).
* ``--state FILE``: progress file (default ``rekey-state.json``). A run that
  stops part way continues from it; ``--reset`` starts over. Rows already on
  the current key are skipped either way, so starting over is always safe.
* ``--resign-archives``: also give run archives signed with a previous key a
  new signature (manifest and data unchanged).
* ``--export-key-history FILE``: write the public archive signing keys
  (current and previous) as JSON for ``verify_run_archive.py --key-history``.
* ``--report FILE``: also write the JSON report to a file.

Exit code 0 = nothing left unreadable and no errors; 1 = something needs a
look (see the report); 2 = usage error.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def _load_state(path: Path, reset: bool) -> dict:
    if reset or not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _save_state(path: Path, state: dict) -> None:
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(state, indent=1, default=str), encoding="utf-8")
    temporary.replace(path)


def _print_report(report: dict) -> None:
    mode = "DRY RUN (nothing written)" if report["dry_run"] else "re-key"
    print(f"{mode}; previous keys configured: {report['previous_keys_configured']}")
    for target, parts in report["targets"].items():
        for part, counts in parts.items():
            label = target if part == "_" else f"{target}:{part}"
            print(f"  {label:<60} scanned {counts['scanned']:>6}  current {counts['current']:>6}  "
                  f"{'to re-key' if report['dry_run'] else 'rekeyed'} {counts['rekeyed']:>6}  "
                  f"unreadable {counts['unreadable']:>4}  skipped {counts['skipped']:>4}")
    totals = report["totals"]
    print(f"  total: scanned {totals['scanned']}, current {totals['current']}, "
          f"{'to re-key' if report['dry_run'] else 'rekeyed'} {totals['rekeyed']}, "
          f"unreadable {totals['unreadable']}")
    for example in report["unreadable_examples"][:20]:
        print(f"  unreadable: {example}")
    for error in report["errors"]:
        print(f"  ERROR: {error}")
    if report["done"]:
        print("Nothing is left on a previous key: SECRET_KEY_PREVIOUS can be removed "
              "(keep the exported archive key history).")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Re-encrypt stored data with the current SECRET_KEY.")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--targets", default="", help="comma-separated targets (default: all but archives)")
    parser.add_argument("--batch-size", type=int, default=200)
    parser.add_argument("--state", default="rekey-state.json")
    parser.add_argument("--reset", action="store_true", help="ignore the saved progress")
    parser.add_argument("--resign-archives", action="store_true")
    parser.add_argument("--evidence-dir", default=None, help="defaults to AEGIS_EVIDENCE_DIR")
    parser.add_argument("--export-key-history", metavar="FILE")
    parser.add_argument("--report", metavar="FILE")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    args = parser.parse_args(argv)

    from app.services import rekey_service

    if args.export_key_history:
        from app.services.agent import run_archive

        Path(args.export_key_history).write_text(
            json.dumps({"format": "prowl-archive-key-history", "keys": run_archive.public_key_history()},
                       indent=1), encoding="utf-8")
        print(f"wrote archive key history to {args.export_key_history}")
        if not (args.targets or args.dry_run or args.resign_archives):
            return 0

    targets = [t.strip() for t in args.targets.split(",") if t.strip()] or list(rekey_service.DEFAULT_TARGETS)
    unknown = [t for t in targets if t not in rekey_service.TARGETS]
    if unknown:
        print(f"error: unknown target(s) {', '.join(unknown)}", file=sys.stderr)
        return 2

    from app.db.database import SessionLocal

    state_path = Path(args.state)
    state = _load_state(state_path, args.reset)

    def progress(current: dict) -> None:
        if not args.dry_run:
            _save_state(state_path, current)

    db = SessionLocal()
    try:
        report = rekey_service.run(db, targets=targets, dry_run=args.dry_run, batch=args.batch_size,
                                   state=state, evidence_root=args.evidence_dir,
                                   resign=args.resign_archives, on_progress=progress)
    finally:
        db.close()
    if not args.dry_run and report["done"]:
        # A finished pass needs no resume point; the next run rescans.
        state_path.unlink(missing_ok=True)
    if args.report:
        Path(args.report).write_text(json.dumps(report, indent=1), encoding="utf-8")
    if args.json:
        print(json.dumps(report, indent=1))
    else:
        _print_report(report)
    return 0 if (report["totals"]["unreadable"] == 0 and not report["errors"]) else 1


if __name__ == "__main__":
    sys.exit(main())
