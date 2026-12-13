#!/usr/bin/env python3
"""Build the compact OWASP WSTG and MITRE ATT&CK lookup files (E51).

Writes, under ``backend/app/services/agent/knowledge_data/``:

* ``attack_enterprise.json``  ATT&CK Enterprise tactics, techniques and
  sub-techniques (not revoked, not deprecated) from the MITRE CTI STIX bundle;
* ``wstg.json``                OWASP WSTG test cases: the stable release
  (v4.2, ids such as ``WSTG-INPV-05``, read from the per-test markdown files)
  and the latest checklist (``checklists/checklist.json`` on master, whose ids
  differ, e.g. ``WSTG-INJT-*``). Each test carries ``version``.

Each entry is ``{"id", "name", "description", "url"}`` plus a few short
fields (``tactics``/``platforms`` for ATT&CK, ``category`` for WSTG).
Descriptions are plain text cut to 300 characters.

Usage (no application imports; run isolated)::

    python -I backend/scripts/build_knowledge_data.py \\
        [--attack PATH_OR_URL] [--wstg PATH_OR_URL] [--wstg-stable-ref v4.2 | ""] [--out DIR]

Defaults download from raw.githubusercontent.com into a new temporary
directory that is removed afterwards. Downloaded content is treated as data
only: it is parsed with ``json`` and every field is type-checked, length-cut
and stripped of markup; nothing from it is executed or used as a path.

Licensing: ATT&CK is (c) The MITRE Corporation, used under the ATT&CK terms of
use; the WSTG-derived file is under CC BY-SA 4.0. See
``knowledge_data/LICENSE.md``, which this script does not touch.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import ssl
import sys
import tempfile
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

ATTACK_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
WSTG_URL = "https://raw.githubusercontent.com/OWASP/wstg/master/checklists/checklist.json"
WSTG_RAW = "https://raw.githubusercontent.com/OWASP/wstg/{ref}/document/"
WSTG_STABLE_REF = "v4.2"
WSTG_STABLE_SITE = "https://owasp.org/www-project-web-security-testing-guide/v42/"
# Only links of this exact shape from the stable table of contents are fetched.
WSTG_DOC_PATH = re.compile(r"^4-Web_Application_Security_Testing/\d{2}-[A-Za-z_\-]{3,80}/\d{2}(?:\.\d{1,2})?-[A-Za-z0-9_\-]{3,120}\.md$")
DEFAULT_OUT = Path(__file__).resolve().parents[1] / "app" / "services" / "agent" / "knowledge_data"
MAX_DOWNLOAD = 200 * 1024 * 1024
DESC_MAX = 300
NAME_MAX = 160

ATTACK_ID = re.compile(r"^(T\d{4}(?:\.\d{3})?|TA\d{4})$")
WSTG_ID = re.compile(r"^WSTG-[A-Z]{3,5}-\d{2}(?:\.\d{1,2})?$")
SAFE_URL = re.compile(r"^https://(attack\.mitre\.org|owasp\.org|wstg\.owasp\.org|www\.owasp\.org)/[\w./%#()\-]*$")


def clean_text(value: Any, limit: int = DESC_MAX) -> str:
    """Plain, single-line text: markdown links and citations removed, cut to ``limit``."""
    if not isinstance(value, str):
        return ""
    text = re.sub(r"\(Citation:[^)]*\)", "", value)
    text = re.sub(r"\[([^\]]{0,200})\]\([^)]{0,500}\)", r"\1", text)  # [label](url) -> label
    text = re.sub(r"<[^>]{0,200}>", "", text)
    text = re.sub(r"[`*_]{1,3}", "", text)
    text = "".join(ch if ch.isprintable() else " " for ch in text)
    text = " ".join(text.split())
    if len(text) > limit:
        cut = text[: limit - 1]
        cut = cut[: cut.rfind(" ")] if " " in cut[limit // 2:] else cut
        text = cut.rstrip(" ,;:") + "…"
    return text


def safe_url(value: Any) -> str:
    return value if isinstance(value, str) and len(value) < 300 and SAFE_URL.match(value) else ""


def fetch(source: str, workdir: Path, name: str) -> Path:
    if not source.startswith("https://"):
        return Path(source)
    destination = workdir / name
    context = ssl.create_default_context(cafile=os.environ.get("SSL_CERT_FILE") or None)
    request = urllib.request.Request(source, headers={"User-Agent": "knowledge-data-builder"})
    with urllib.request.urlopen(request, timeout=300, context=context) as response, \
            open(destination, "wb") as stream:
        total = 0
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_DOWNLOAD:
                raise SystemExit(f"{source} is larger than {MAX_DOWNLOAD} bytes")
            stream.write(chunk)
    return destination


def _mitre_ref(obj: Dict[str, Any]) -> Optional[Dict[str, str]]:
    for ref in obj.get("external_references") or []:
        if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack":
            return ref
    return None


def build_attack(path: Path) -> Dict[str, Any]:
    with open(path, encoding="utf-8") as stream:
        bundle = json.load(stream)
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        raise SystemExit("ATT&CK source is not a STIX bundle")
    tactics: Dict[str, Dict[str, Any]] = {}
    techniques: List[Dict[str, Any]] = []
    modified = ""
    for obj in bundle.get("objects") or []:
        if not isinstance(obj, dict) or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        kind = obj.get("type")
        if kind not in ("attack-pattern", "x-mitre-tactic"):
            continue
        ref = _mitre_ref(obj)
        external_id = (ref or {}).get("external_id")
        if not isinstance(external_id, str) or not ATTACK_ID.match(external_id):
            continue
        entry = {
            "id": external_id,
            "name": clean_text(obj.get("name"), NAME_MAX),
            "description": clean_text(obj.get("description")),
            "url": safe_url((ref or {}).get("url")),
        }
        if isinstance(obj.get("modified"), str):
            modified = max(modified, obj["modified"][:10])
        if kind == "x-mitre-tactic":
            short = obj.get("x_mitre_shortname")
            if isinstance(short, str) and re.fullmatch(r"[a-z\-]{3,40}", short):
                entry["shortname"] = short
            tactics[external_id] = entry
            continue
        phases = [p.get("phase_name") for p in obj.get("kill_chain_phases") or []
                  if isinstance(p, dict) and p.get("kill_chain_name") == "mitre-attack"]
        entry["tactics"] = sorted({p for p in phases if isinstance(p, str) and re.fullmatch(r"[a-z\-]{3,40}", p)})
        platforms = [p for p in obj.get("x_mitre_platforms") or [] if isinstance(p, str) and len(p) < 40]
        entry["platforms"] = sorted({clean_text(p, 40) for p in platforms})[:12]
        techniques.append(entry)
    techniques.sort(key=lambda e: e["id"])
    return {
        "source": "MITRE ATT&CK Enterprise (mitre/cti STIX bundle)",
        "source_url": ATTACK_URL,
        "source_modified": modified,
        "license": "ATT&CK terms of use; see LICENSE.md",
        "tactics": sorted(tactics.values(), key=lambda e: e["id"]),
        "techniques": techniques,
    }


def build_wstg(path: Path) -> Dict[str, Any]:
    with open(path, encoding="utf-8") as stream:
        data = json.load(stream)
    categories = data.get("categories") if isinstance(data, dict) else None
    if not isinstance(categories, dict):
        raise SystemExit("WSTG source is not the checklist JSON")
    tests: List[Dict[str, Any]] = []
    out_categories: List[Dict[str, str]] = []
    for category_name, category in categories.items():
        if not isinstance(category, dict):
            continue
        category_id = category.get("id")
        if not isinstance(category_id, str) or not re.fullmatch(r"WSTG-[A-Z]{3,5}", category_id):
            continue
        out_categories.append({"id": category_id, "name": clean_text(category_name, NAME_MAX)})
        for test in category.get("tests") or []:
            if not isinstance(test, dict):
                continue
            test_id = test.get("id")
            if not isinstance(test_id, str) or not WSTG_ID.match(test_id):
                continue
            objectives = [o for o in test.get("objectives") or [] if isinstance(o, str)]
            tests.append({
                "id": test_id,
                "name": clean_text(test.get("name"), NAME_MAX),
                "description": clean_text(" ".join(objectives)),
                "url": safe_url(test.get("reference")),
                "category": category_id,
                "version": "latest",
            })
    tests.sort(key=lambda e: e["id"])
    return {
        "source": "OWASP Web Security Testing Guide checklist (OWASP/wstg)",
        "source_url": WSTG_URL,
        "license": "CC BY-SA 4.0; see LICENSE.md",
        "categories": out_categories,
        "tests": tests,
    }


def _markdown_objectives(text: str) -> str:
    """Bullets of the "Test Objectives" section, else the first Summary paragraph."""
    sections = re.split(r"^##\s+", text, flags=re.M)
    for section in sections:
        if section.lower().startswith("test objectives"):
            bullets = [line[2:].strip() for line in section.splitlines()[1:] if line.startswith("- ")]
            if bullets:
                return " ".join(bullets)
    for section in sections:
        if section.lower().startswith("summary"):
            paragraphs = [p.strip() for p in section.split("\n\n")[1:] if p.strip()]
            if paragraphs:
                return paragraphs[0]
    return ""


def build_wstg_stable(ref: str, workdir: Path, toc: Optional[str] = None,
                      docs: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Stable-release tests from the table of contents and each test's markdown.

    ``toc``/``docs`` point at local copies (tests); otherwise both are
    downloaded from raw.githubusercontent.com at ``ref``.
    """
    if not re.fullmatch(r"v\d\.\d", ref):
        raise SystemExit("--wstg-stable-ref must look like v4.2")
    base = WSTG_RAW.format(ref=ref)
    toc_path = Path(toc) if toc else fetch(base + "README.md", workdir, "wstg-toc.md")
    links = re.findall(r"^#{4,5}\s+[\d.]+\s+\[[^\]]{1,200}\]\(([^)\s]{1,300})\)",
                       toc_path.read_text(encoding="utf-8"), flags=re.M)
    version = ref.lstrip("v")
    site = WSTG_STABLE_SITE if ref == WSTG_STABLE_REF else ""
    tests: Dict[str, Dict[str, Any]] = {}
    for index, link in enumerate(dict.fromkeys(links)):
        if not WSTG_DOC_PATH.match(link):
            continue
        if docs is not None:
            path = docs / link
            if not path.is_file():
                continue
        else:
            path = fetch(base + link, workdir, f"wstg-{index:03d}.md")
        text = path.read_text(encoding="utf-8")[:400_000]
        match = re.search(r"^\|\s*(WSTG-[A-Z]{3,5}-\d{2}(?:\.\d{1,2})?)\s*\|", text, flags=re.M)
        title = re.search(r"^#\s+(.{3,200})$", text, flags=re.M)
        if not match or not title or not WSTG_ID.match(match.group(1)):
            continue
        test_id = match.group(1)
        tests.setdefault(test_id, {
            "id": test_id,
            "name": clean_text(title.group(1), NAME_MAX),
            "description": clean_text(_markdown_objectives(text)),
            "url": safe_url(site + link[:-3]) if site else "",
            "category": test_id.rsplit("-", 1)[0],
            "version": version,
        })
    return sorted(tests.values(), key=lambda e: e["id"])


def write(out: Path, name: str, payload: Dict[str, Any]) -> int:
    payload = {**payload, "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d")}
    data = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode()
    out.mkdir(parents=True, exist_ok=True)
    (out / name).write_bytes(data + b"\n")
    return len(data)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--attack", default=ATTACK_URL, help="STIX bundle path or https URL")
    parser.add_argument("--wstg", default=WSTG_URL, help="WSTG checklist.json path or https URL")
    parser.add_argument("--wstg-stable-ref", default=WSTG_STABLE_REF,
                        help='stable WSTG tag to add (e.g. v4.2); "" to skip')
    parser.add_argument("--wstg-stable-toc", help="local copy of document/README.md at that tag")
    parser.add_argument("--wstg-stable-docs", help="local copy of document/ at that tag")
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    args = parser.parse_args(argv)
    workdir = Path(tempfile.mkdtemp(prefix="knowledge-src-"))
    try:
        attack = build_attack(fetch(args.attack, workdir, "enterprise-attack.json"))
        wstg = build_wstg(fetch(args.wstg, workdir, "wstg-checklist.json"))
        if args.wstg_stable_ref:
            stable = build_wstg_stable(args.wstg_stable_ref, workdir, args.wstg_stable_toc,
                                       Path(args.wstg_stable_docs) if args.wstg_stable_docs else None)
            wstg["tests"] = sorted(stable + wstg["tests"], key=lambda e: (e["id"], e["version"]))
            wstg["stable_ref"] = args.wstg_stable_ref
            wstg["stable_source_url"] = WSTG_RAW.format(ref=args.wstg_stable_ref)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    out = Path(args.out)
    size_a = write(out, "attack_enterprise.json", attack)
    size_w = write(out, "wstg.json", wstg)
    print(f"attack_enterprise.json: {len(attack['techniques'])} techniques, "
          f"{len(attack['tactics'])} tactics, {size_a} bytes")
    print(f"wstg.json: {len(wstg['tests'])} tests, {size_w} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
