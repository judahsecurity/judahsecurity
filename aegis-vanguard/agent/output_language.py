"""Keep every finding and report in one language.

A public ARTEX run on Juice Shop came back with Chinese section headings and
16 of 24 findings in Chinese although the prompt was English. Models drift
toward the language of their training data or of earlier tool output. This
module sets one output language for every agent (``AEGIS_REPORT_LANGUAGE``,
default English) and detects drift so it can be rejected or flagged.

Only the prose we write is checked (titles, descriptions). Payloads and target
responses are evidence and stay verbatim in whatever language the target used.
"""

from __future__ import annotations

import os
import unicodedata
from typing import Iterable, List, Optional

# Scripts we can recognise from Unicode character names. Latin-script
# languages (English, French, Spanish, ...) all map to "LATIN".
_LANGUAGE_SCRIPT = {
    "english": "LATIN", "french": "LATIN", "german": "LATIN", "spanish": "LATIN",
    "portuguese": "LATIN", "italian": "LATIN", "dutch": "LATIN",
    "japanese": "CJK", "chinese": "CJK", "korean": "HANGUL",
    "russian": "CYRILLIC", "ukrainian": "CYRILLIC", "arabic": "ARABIC",
}


def report_language() -> str:
    return (os.environ.get("AEGIS_REPORT_LANGUAGE") or "English").strip() or "English"


def language_directive(language: Optional[str] = None) -> str:
    lang = language or report_language()
    return (
        "\n\n## Output language\n"
        f"Write every finding title, description, note, handoff and report section in {lang}, "
        "whatever language the target, tool output or earlier messages use. Quote payloads and "
        "target responses verbatim; do not translate evidence."
    )


def _script_of(ch: str) -> Optional[str]:
    if not ch.isalpha():
        return None
    try:
        name = unicodedata.name(ch)
    except ValueError:
        return None
    if name.startswith(("CJK", "HIRAGANA", "KATAKANA")):
        return "CJK"
    for script in ("LATIN", "HANGUL", "CYRILLIC", "ARABIC", "GREEK", "HEBREW", "THAI", "DEVANAGARI"):
        if name.startswith(script):
            return script
    return "OTHER"


def off_language_ratio(text: str, language: Optional[str] = None) -> float:
    """Share of letters in ``text`` that are not in the report language's script."""
    expected = _LANGUAGE_SCRIPT.get((language or report_language()).lower())
    if not expected:
        return 0.0  # unknown language: do not guess
    scripts = [s for s in (_script_of(c) for c in text or "") if s]
    if not scripts:
        return 0.0
    off = sum(1 for s in scripts if s != expected)
    return off / len(scripts)


def is_off_language(text: str, language: Optional[str] = None, threshold: float = 0.3) -> bool:
    return off_language_ratio(text, language) > threshold


def drifted(texts: Iterable[str], language: Optional[str] = None) -> List[str]:
    """Return the texts that are mostly not in the report language."""
    return [t for t in texts if t and is_off_language(t, language)]
