#!/usr/bin/env python3
"""Container entrypoint: make named-volume cache dirs writable, then drop to appuser."""
from __future__ import annotations

import os
import pwd
import subprocess
import sys
from pathlib import Path


def _chown_tree(path: Path, uid: int, gid: int, *, recursive: bool = True) -> None:
    try:
        os.chown(path, uid, gid)
    except OSError:
        return
    for child in path.rglob("*") if recursive else ():
        try:
            os.chown(child, uid, gid)
        except OSError:
            continue


def _trust_browser_proxy_ca() -> None:
    if not os.environ.get("AEGIS_ASSESSMENT_PROXY_URL", "").strip():
        return
    from app.services.agent.assessment_proxy import (
        assessment_ca_bundle,
        assessment_proxy_url,
    )

    certificate = assessment_ca_bundle(assessment_proxy_url())
    database = Path.home() / ".pki" / "nssdb"
    database.mkdir(parents=True, exist_ok=True, mode=0o700)
    location = "sql:" + str(database)
    if not (database / "cert9.db").exists():
        subprocess.run(
            ["certutil", "-N", "-d", location, "--empty-password"],
            check=True, capture_output=True,
        )
    nickname = "Prowl Assessment CA"
    subprocess.run(
        ["certutil", "-D", "-d", location, "-n", nickname],
        check=False, capture_output=True,
    )
    subprocess.run(
        ["certutil", "-A", "-d", location, "-n", nickname, "-t", "C,,",
         "-i", str(certificate)],
        check=True, capture_output=True,
    )


def main() -> None:
    if len(sys.argv) < 2:
        sys.stderr.write("docker-entrypoint: missing command\n")
        sys.exit(1)

    evidence_directory = Path(os.environ.get("AEGIS_EVIDENCE_DIR") or "/app/data/evidence")
    # Agent session workspaces (uploads, scripts, sandbox files): a named volume.
    workspace_directory = Path(os.environ.get("AGENT_WORKSPACE_ROOT") or "/app/data/agent_workspaces")
    writable_directories = {
        Path(os.environ.get("DELPHI_CACHE_DIR") or "/app/data/delphi_cache"),
        evidence_directory,
        Path(
            os.environ.get("AEGIS_INTERACTSH_STATE_DIR")
            or "/app/data/interactsh"
        ),
        workspace_directory,
    }
    for directory in writable_directories:
        try:
            directory.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass

    if os.geteuid() == 0:
        try:
            user = pwd.getpwnam("appuser")
            for directory in writable_directories:
                _chown_tree(directory, user.pw_uid, user.pw_gid,
                            recursive=directory not in (evidence_directory, workspace_directory))
            os.initgroups("appuser", user.pw_gid)
            os.setgid(user.pw_gid)
            os.setuid(user.pw_uid)
            os.environ["HOME"] = user.pw_dir
            os.environ["USER"] = "appuser"
            os.environ["LOGNAME"] = "appuser"
        except Exception as exc:
            sys.stderr.write(f"docker-entrypoint: privilege drop failed ({exc}); continuing\n")

    _trust_browser_proxy_ca()
    os.execvp(sys.argv[1], sys.argv[1:])


if __name__ == "__main__":
    main()
