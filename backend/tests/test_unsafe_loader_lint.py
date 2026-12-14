"""P16 (ARTEX #1150): no unsafe deserializer in Prowl's own code.

Prowl parses YAML from places an operator or a target can influence (skill
packs, methodology cards, imported templates, harness configs). Only the safe
loaders may be used: ``yaml.safe_load`` / ``safe_load_all``, or ``yaml.load``
with ``SafeLoader`` / ``CSafeLoader``. ``pickle`` / ``marshal`` / ``dill`` /
``shelve`` / ``joblib`` / ``torch.load`` loads are not used at all.

The check walks the AST of every Python file in the backend, the harness and
aegis-vanguard, so text that merely names a loader (a prompt, a report
template) is not flagged.
"""

from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCAN = [ROOT / "backend" / "app", ROOT / "backend" / "probe_sandbox",
        ROOT / "backend" / "packages", ROOT / "harness", ROOT / "aegis-vanguard"]
SKIP_PARTS = {"node_modules", ".venv", "venv", "site-packages", "__pycache__"}

SAFE_YAML_LOADERS = {"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"}
UNSAFE_YAML_CALLS = {"unsafe_load", "unsafe_load_all", "full_load", "full_load_all"}
BANNED_MODULE_LOADS = {
    "pickle": {"load", "loads", "Unpickler"},
    "cPickle": {"load", "loads", "Unpickler"},
    "marshal": {"load", "loads"},
    "dill": {"load", "loads"},
    "cloudpickle": {"load", "loads"},
    "joblib": {"load"},
    "shelve": {"open"},
    "torch": {"load"},
}


def _name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def violations_in(source: str, filename: str = "<src>") -> list[str]:
    tree = ast.parse(source, filename=filename)
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        owner = _name(node.func.value)
        attr = node.func.attr
        where = f"{filename}:{node.lineno}"
        if owner == "yaml" and attr in UNSAFE_YAML_CALLS:
            found.append(f"{where}: yaml.{attr}")
        elif owner == "yaml" and attr in ("load", "load_all"):
            loader = next((kw.value for kw in node.keywords if kw.arg == "Loader"), None)
            if loader is None and len(node.args) > 1:
                loader = node.args[1]
            if loader is None or _name(loader) not in SAFE_YAML_LOADERS:
                found.append(f"{where}: yaml.{attr} without a safe Loader")
        elif attr in BANNED_MODULE_LOADS.get(owner, ()):
            found.append(f"{where}: {owner}.{attr}")
    return found


def _python_files():
    for base in SCAN:
        if not base.exists():
            continue
        for path in base.rglob("*.py"):
            if SKIP_PARTS & set(path.parts):
                continue
            yield path


def test_checker_flags_unsafe_and_allows_safe_loaders():
    bad = (
        "import yaml, pickle\n"
        "yaml.load(s)\n"
        "yaml.load(s, Loader=yaml.Loader)\n"
        "yaml.load_all(s, yaml.UnsafeLoader)\n"
        "yaml.full_load(s)\n"
        "yaml.unsafe_load(s)\n"
        "pickle.loads(b)\n"
    )
    assert len(violations_in(bad)) == 6
    good = (
        "import yaml\n"
        "yaml.safe_load(s)\n"
        "yaml.safe_load_all(s)\n"
        "yaml.load(s, Loader=yaml.SafeLoader)\n"
        "yaml.load(s, Loader=CSafeLoader)\n"
        "x = 'never call pickle.loads() or yaml.load() on target data'\n"
    )
    assert violations_in(good) == []


def test_no_unsafe_deserializer_in_prowl_code():
    problems = []
    for path in _python_files():
        try:
            source = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        try:
            problems += violations_in(source, str(path.relative_to(ROOT)))
        except SyntaxError:
            continue
    assert problems == [], "unsafe deserializer calls:\n" + "\n".join(problems)
