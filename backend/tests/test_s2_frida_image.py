"""s2: the probe-runner toolbox installs Frida hash-pinned."""

import re
from pathlib import Path

_DIR = Path(__file__).resolve().parents[1] / "probe_sandbox"


def _requirements():
    text = (_DIR / "requirements-frida.txt").read_text()
    body = re.sub(r"\\\n\s*", " ", "\n".join(l for l in text.splitlines() if not l.startswith("#")))
    return [line.split() for line in body.splitlines() if line.strip()]


def test_every_requirement_is_pinned_with_hashes():
    reqs = _requirements()
    names = {parts[0].split("==")[0] for parts in reqs}
    assert {"frida", "frida-tools", "websockets", "prompt-toolkit", "pygments",
            "colorama", "wcwidth"} <= names
    for parts in reqs:
        assert re.fullmatch(r"[a-z0-9-]+==[0-9][0-9a-z.]*", parts[0]), parts[0]
        hashes = [p for p in parts[1:] if p.startswith("--hash=")]
        assert hashes and len(hashes) == len(parts) - 1
        assert all(re.fullmatch(r"--hash=sha256:[0-9a-f]{64}", h) for h in hashes)


def test_dockerfile_installs_frida_with_require_hashes_in_the_full_toolbox():
    dockerfile = (_DIR / "Dockerfile").read_text()
    assert "COPY probe_sandbox/requirements-frida.txt" in dockerfile
    assert re.search(r"pip install --no-cache-dir --require-hashes --only-binary :all: \\\n\s*"
                     r"-r /tmp/requirements-frida.txt", dockerfile)
    assert 'ARG PROBE_WITH_FRIDA=1' in dockerfile
