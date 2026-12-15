"""g2: scripts/backup.sh (POSIX sh) with a stub pg_dump."""

import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "backup.sh"
SH = shutil.which("dash") or shutil.which("sh")

pytestmark = pytest.mark.skipif(SH is None, reason="no POSIX sh")

STUB = """#!/bin/sh
printf '%s\\n' "$*" >> "$STUB_LOG"
printf 'PGPASSWORD=%s\\n' "${PGPASSWORD:-}" >> "$STUB_LOG"
[ -n "${STUB_FAIL:-}" ] && exit 3
for arg in "$@"; do
  case $arg in --file=*) printf 'PGDMP fake' > "${arg#--file=}" ;; esac
done
"""


@pytest.fixture
def box(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    stub = bin_dir / "pg_dump"
    stub.write_text(STUB)
    stub.chmod(0o755)
    evidence = tmp_path / "evidence"
    (evidence / "run-1").mkdir(parents=True)
    (evidence / "run-1" / "proof.json").write_text("{}")
    dest = tmp_path / "backups"
    log = tmp_path / "pg_dump.log"
    base_env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(tmp_path / "home"),
                "STUB_LOG": str(log), "AEGIS_EVIDENCE_DIR": str(evidence),
                "AGENT_WORKSPACE_DIR": str(tmp_path / "no-workspaces")}

    def run(*args, **env):
        merged = {**base_env, **{k: v for k, v in env.items() if v is not None}}
        for k, v in env.items():
            if v is None:
                merged.pop(k, None)
        return subprocess.run([SH, str(SCRIPT), "--dest", str(dest), *args], env=merged,
                              capture_output=True, text=True, timeout=60)

    return type("Box", (), {"run": staticmethod(run), "dest": dest, "log": log, "tmp": tmp_path})


def _sets(dest):
    return sorted(p.name for p in dest.iterdir()) if dest.exists() else []


def test_refuses_without_database_config(box):
    r = box.run()
    assert r.returncode == 2 and "no database configured" in r.stderr
    assert not box.dest.exists()
    r = box.run(BACKUP_PG_DOCKER_SERVICE="db")
    assert r.returncode == 2 and "POSTGRES_USER" in r.stderr
    r = box.run(DATABASE_URL="mysql://u@h/db")
    assert r.returncode == 2


def test_dry_run_writes_nothing(box):
    r = box.run("--dry-run", DATABASE_URL="postgresql://u:pw@db:5432/asm")
    assert r.returncode == 0, r.stderr
    assert "would run: pg_dump" in r.stdout and "evidence.tar.gz" in r.stdout
    assert "pw" not in r.stdout.replace("dry run", "")
    assert not box.dest.exists() and not box.log.exists()


def test_backup_set_contents_and_password_kept_out_of_argv(box):
    r = box.run(DATABASE_URL="postgresql+psycopg2://asm:s3cret@db:5432/asm_db")
    assert r.returncode == 0, r.stderr
    [name] = _sets(box.dest)
    assert name.startswith("asm-backup-") and not name.endswith(".partial")
    folder = box.dest / name
    assert (folder / "db.dump").read_text() == "PGDMP fake"
    with tarfile.open(folder / "evidence.tar.gz") as tar:
        assert "evidence/run-1/proof.json" in tar.getnames()
    assert not (folder / "workspaces.tar.gz").exists()  # missing dir is skipped
    sums = (folder / "SHA256SUMS").read_text()
    assert "db.dump" in sums and "evidence.tar.gz" in sums
    log = box.log.read_text()
    assert "--dbname=postgresql://asm@db:5432/asm_db" in log and "s3cret" not in log.splitlines()[0]
    assert "PGPASSWORD=s3cret" in log
    assert oct(folder.stat().st_mode & 0o777) == "0o700"


def test_rotation_keeps_newest_complete_sets(box):
    box.dest.mkdir()
    for stamp in ("20200101T000000Z", "20200102T000000Z", "20200103T000000Z"):
        (box.dest / f"asm-backup-{stamp}").mkdir()
    (box.dest / "asm-backup-20190101T000000Z.partial").mkdir()
    (box.dest / "unrelated").mkdir()
    r = box.run("--keep", "2", PGHOST="db", PGDATABASE="asm")
    assert r.returncode == 0, r.stderr
    sets = _sets(box.dest)
    assert "asm-backup-20200101T000000Z" not in sets and "asm-backup-20200102T000000Z" not in sets
    assert "asm-backup-20200103T000000Z" in sets
    assert "asm-backup-20190101T000000Z.partial" in sets and "unrelated" in sets
    assert len([s for s in sets if s.startswith("asm-backup-") and not s.endswith(".partial")]) == 2


def test_failed_dump_leaves_no_set_and_rotates_nothing(box):
    box.dest.mkdir()
    (box.dest / "asm-backup-20200101T000000Z").mkdir()
    r = box.run("--keep", "1", DATABASE_URL="postgresql://u:pw@db/asm", STUB_FAIL="1")
    assert r.returncode == 1 and "pg_dump failed" in r.stderr
    assert _sets(box.dest) == ["asm-backup-20200101T000000Z"]


def test_bad_keep_is_refused(box):
    assert box.run("--keep", "0", PGHOST="h", PGDATABASE="d").returncode == 2
    assert box.run("--keep", "x", PGHOST="h", PGDATABASE="d").returncode == 2


@pytest.mark.skipif(shutil.which("shellcheck") is None, reason="shellcheck not installed")
def test_shellcheck_clean():
    r = subprocess.run(["shellcheck", "-s", "sh", str(SCRIPT)], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout
