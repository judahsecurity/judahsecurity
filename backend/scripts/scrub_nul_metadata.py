"""One-off/idempotent: strip NUL characters from vulnerabilities.metadata.

Rows whose metadata JSON holds a \\u0000 escape break every Postgres
``metadata -> / ->>`` query that touches them ("unsupported Unicode escape
sequence"), which stalled the severity worker. Find them with a text match
(no JSON decoding), load through SQLAlchemy (Python decodes \\u0000 fine),
and save: the model's before_update hook strips the NULs.

    docker exec asm_backend python scripts/scrub_nul_metadata.py
"""

import sys

from sqlalchemy import Text, cast

sys.path.insert(0, "/app")

import app.models  # noqa: E402,F401 — register models
from app.db.database import SessionLocal  # noqa: E402
from app.models.vulnerability import Vulnerability, scrub_nul  # noqa: E402

BATCH = 200


def main() -> int:
    db = SessionLocal()
    fixed = 0
    last_id = 0
    try:
        while True:
            # Text match only; the backslash is escaped for LIKE.
            ids = [
                r[0]
                for r in db.query(Vulnerability.id)
                .filter(Vulnerability.id > last_id)
                .filter(cast(Vulnerability.metadata_, Text).like("%\\\\u0000%"))
                .order_by(Vulnerability.id)
                .limit(BATCH)
                .all()
            ]
            if not ids:
                break
            for vuln in db.query(Vulnerability).filter(Vulnerability.id.in_(ids)).all():
                vuln.metadata_ = scrub_nul(vuln.metadata_)
                # Re-evaluate with clean data on the next worker tick.
                vuln.sev_dirty = True
            db.commit()
            fixed += len(ids)
            last_id = ids[-1]
            print(f"scrubbed {fixed} finding(s) so far (last id {last_id})", flush=True)
    finally:
        db.close()
    print(f"done: scrubbed NUL characters from {fixed} finding(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
