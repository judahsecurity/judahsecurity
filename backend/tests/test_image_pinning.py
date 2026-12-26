"""Images are pinned by digest and every downloaded tool has a checksum (ARTEX A5)."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BACKEND = ROOT / "backend"
DOCKERFILES = [
    BACKEND / "Dockerfile", BACKEND / "Dockerfile.scanner",
    BACKEND / "probe_sandbox" / "Dockerfile", BACKEND / "ghidra_sidecar" / "Dockerfile",
    ROOT / "frontend" / "Dockerfile", ROOT / "aegis-vanguard" / "Dockerfile",
    ROOT / "aegis-oracle" / "Dockerfile",
]
ARCH_VALUES = {
    "PD_ARCH": ("amd64", "arm64"), "ARCH_SUFFIX": ("amd64", "arm64"),
    "FX_ARCH": ("x86_64", "aarch64"), "GL_ARCH": ("x64", "arm64"),
    "KR_ARCH": ("amd64", "arm64"), "TH_ARCH": ("amd64", "arm64"),
    "TV_ARCH": ("64bit", "ARM64"), "DARCH": ("x86_64", "aarch64"),
    "FFUF_ARCH": ("amd64", "arm64"),
}
# Releases with no build for one architecture: the Dockerfile skips them there.
MISSING_ARCH = {"naabu_2.3.3_linux_arm64.zip"}


def _checksums():
    names = set()
    for line in (BACKEND / "tool-checksums.sha256").read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            digest, name = line.split()
            assert re.fullmatch(r"[0-9a-f]{64}", digest), line
            names.add(name)
    return names


def _args(text):
    return dict(re.findall(r"^ARG (\w+)=(\S+)", text, re.M))


def _expand(template, args):
    for key, value in args.items():
        template = template.replace("${%s}" % key, value)
    variables = sorted(set(re.findall(r"\$\{(\w+)\}", template)))
    if not variables:
        return [template]
    names = []
    for i in range(2):
        name = template
        for var in variables:
            name = name.replace("${%s}" % var, ARCH_VALUES[var][i])
        names.append(name)
    return names


def test_every_external_base_image_is_pinned_by_digest():
    for path in DOCKERFILES:
        stages = set()
        for line in path.read_text().splitlines():
            match = re.match(r"FROM\s+(\S+)(?:\s+AS\s+(\S+))?", line, re.I)
            if not match:
                continue
            image, stage = match.groups()
            if image not in stages:
                assert "@sha256:" in image, f"{path.name}: {line}"
            if stage:
                stages.add(stage)


def test_compose_pulls_only_pinned_images():
    for line in (ROOT / "docker-compose.yml").read_text().splitlines():
        match = re.match(r"\s+image:\s+(\S+)", line)
        if match and not match.group(1).startswith("${"):
            assert "@sha256:" in match.group(1), line


def test_every_verified_download_has_checksums_for_both_architectures():
    known = _checksums()
    seen = 0
    for path in (BACKEND / "Dockerfile", BACKEND / "Dockerfile.scanner",
                 BACKEND / "probe_sandbox" / "Dockerfile"):
        text = path.read_text()
        args = _args(text)
        for match in re.finditer(r'fetch-verified\s+\\?\s*"([^"]+)"\s+\\?\s*(\S+)(?:\s+"([^"]+)")?',
                                 text):
            url, _out, key = match.groups()
            template = key or url.rsplit("/", 1)[-1]
            for name in _expand(template, args):
                seen += 1
                assert name in known or name in MISSING_ARCH, f"{path.name}: no checksum for {name}"
    assert seen >= 40


def test_no_unverified_fetches_remain():
    for path in (BACKEND / "Dockerfile", BACKEND / "Dockerfile.scanner",
                 BACKEND / "probe_sandbox" / "Dockerfile"):
        text = path.read_text()
        assert not re.search(r"\|\s*sh\b", text), f"{path.name}: piped install script"
        assert not re.search(r"(?:curl|wget)[^\n]*github\.com/[^\n]*releases/download", text), \
            f"{path.name}: release download outside fetch-verified"
        assert "git clone" not in text, f"{path.name}: clone not pinned to a commit"
        assert "raw.githubusercontent.com" not in text or re.search(
            r"raw\.githubusercontent\.com/[^/]+/[^/]+/[0-9a-f]{40}/", text), path.name
        for spec in re.findall(r"""git\+https://[^\s'"]+""", text):
            assert re.search(r"@[0-9a-f]{40}$", spec), spec
