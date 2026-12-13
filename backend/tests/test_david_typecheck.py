"""David's code must type-check (pyright, pyright-david.json).

Skipped where pyright is not installed; set PYRIGHT to its path, or put it
on PATH. The config enables the checks that catch real bugs here: argument,
attribute, call and return types, exhaustive ``match`` on the state enums,
missing parameter annotations and unused imports.
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1]
PYRIGHT = os.environ.get("PYRIGHT") or shutil.which("pyright")


@pytest.mark.skipif(not PYRIGHT, reason="pyright not installed (set PYRIGHT)")
def test_david_type_checks_clean():
    res = subprocess.run(
        [PYRIGHT, "-p", str(BACKEND / "pyright-david.json"), "--pythonpath", sys.executable],
        cwd=BACKEND, capture_output=True, text=True, timeout=300,
    )
    assert res.returncode == 0, res.stdout[-4000:]
