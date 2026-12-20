"""
Detection judge.

Given the scanner's produced findings and a target's ground-truth
``expected_findings``, decide which expected defects were detected (recall) and
which produced findings correspond to nothing expected (candidate false
positives → precision).

Two backends:

* ``heuristic`` — deterministic, offline. Matches on vulnerability category and
  (when available) endpoint overlap. Needs no API key; used in CI/tests.
* ``anthropic`` / ``openai`` — an LLM maps produced findings to expected ones,
  which is more tolerant of naming/phrasing differences. Requires an API key.

Both return the same :class:`JudgeResult` shape so the tally code is agnostic.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit, unquote
from typing import Any, Callable, Dict, List, Optional

from ..findings import NormalizedFinding, categorize, vulnerabilities

# An LLM call: (system_prompt, user_prompt) -> raw text response.
LLMCall = Callable[[str, str], str]


@dataclass
class JudgeResult:
    detected: List[str] = field(default_factory=list)          # expected ids found
    missed: List[str] = field(default_factory=list)            # expected ids not found
    matches: List[Dict[str, Any]] = field(default_factory=list)  # expected_id -> finding
    false_positives: List[Dict[str, Any]] = field(default_factory=list)
    verified_true_positive_count: int = 0
    verified_false_positive_count: int = 0
    verified_false_negative_count: int = 0
    true_positive_count: int = 0
    false_positive_count: int = 0
    false_negative_count: int = 0
    # Set when the requested model judge could not be used for this target
    # (malformed output) and the deterministic matcher graded it instead.
    judge_fallback: str = ""

    def metrics(self) -> Dict[str, float]:
        tp, fp, fn = (
            self.true_positive_count,
            self.false_positive_count,
            self.false_negative_count,
        )
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (
            2 * precision * recall / (precision + recall)
            if (precision + recall)
            else 0.0
        )
        return {
            "verified_true_positives": self.verified_true_positive_count,
            "verified_false_positives": self.verified_false_positive_count,
            "verified_false_negatives": self.verified_false_negative_count,
            "verified_recall": round(self.verified_true_positive_count / (tp + fn), 4) if tp + fn else 0.0,
            "verified_precision": round(self.verified_true_positive_count / max(1, self.verified_true_positive_count + self.verified_false_positive_count), 4),
            "true_positives": tp,
            "false_positives": fp,
            "false_negatives": fn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
        }


def _endpoint_overlap(expected_endpoint: str, finding: NormalizedFinding) -> bool:
    if not expected_endpoint:
        return True
    observed = finding.endpoint or finding.url
    if not observed:
        return False
    expected_url, observed_url = urlsplit(expected_endpoint), urlsplit(observed)
    if expected_url.netloc and expected_url.netloc.lower() != observed_url.netloc.lower():
        return False
    expected_path = unquote(expected_url.path).rstrip("/") or "/"
    observed_path = unquote(observed_url.path).rstrip("/") or "/"
    # Explicit placeholders match one path segment, never an arbitrary suffix.
    pattern = re.escape(expected_path)
    pattern = re.sub(r"\\\{[^}]+\\\}", "[^/]+", pattern)
    return bool(re.fullmatch(pattern, observed_path))


def _compatible(exp: dict, finding: NormalizedFinding) -> bool:
    category = (exp.get("category") or categorize(exp.get("description", ""))).lower()
    accepted = {category, *(str(value).lower() for value in exp.get("accepted_categories", []))}
    if finding.category not in accepted:
        return False
    # ``endpoint_aliases`` keeps reports made against a renamed lab route
    # scoreable (see class_lab_manifest.LEGACY_ROUTES).
    endpoints = [exp.get("endpoint", ""), *(exp.get("endpoint_aliases") or [])]
    if not any(_endpoint_overlap(endpoint, finding) for endpoint in endpoints):
        return False
    return all(not exp.get(k) or exp[k] == finding.raw.get(k) for k in ("identity", "tenant", "method"))


def _result(vulns, expected, pairs):
    result = JudgeResult()
    matched = {idx for _, idx in pairs}
    detected = {eid for eid, _ in pairs}
    result.detected = [e["id"] for e in expected if e["id"] in detected]
    result.missed = [e["id"] for e in expected if e["id"] not in detected]
    for eid, idx in pairs:
        f = vulns[idx]
        result.matches.append({"expected_id": eid, "finding_title": f.title,
                               "category": f.category, "confirmed": f.is_confirmed,
                               "verified": f.is_verified})
        result.verified_true_positive_count += int(f.is_verified)
    detected_expected = [e for e in expected if e["id"] in detected]
    for idx, f in enumerate(vulns):
        if idx not in matched:
            # Multiple scanners/agents commonly report the same ground-truth
            # defect under different titles. Once that defect has a one-to-one
            # match, additional compatible records are duplicates, not false
            # positives. Distinct locations/categories remain countable FPs.
            if any(_compatible(exp, f) for exp in detected_expected):
                continue
            result.false_positives.append({"title": f.title, "category": f.category, "severity": f.severity})
            result.verified_false_positive_count += int(f.is_verified)
    result.true_positive_count = len(pairs)
    result.false_positive_count = len(result.false_positives)
    result.false_negative_count = len(result.missed)
    result.verified_false_negative_count = len(expected) - result.verified_true_positive_count
    return result


def _validate_expected(expected):
    ids = [e.get("id") for e in expected]
    if any(not i for i in ids) or len(ids) != len(set(ids)):
        raise ValueError("Ground-truth defect IDs must be present and unique")


def judge_heuristic(findings: List[NormalizedFinding], expected: List[Dict[str, Any]]) -> JudgeResult:
    _validate_expected(expected)
    vulns = vulnerabilities(findings)
    # Maximum one-to-one matching. One broad finding never counts as several bugs.
    matching = {}
    # Prefer terminal PoC evidence when several scanners/agents report the
    # same defect. Otherwise an earlier unverified candidate can consume the
    # one-to-one match and make verified recall incorrectly read as zero.
    order = sorted(
        range(len(vulns)),
        key=lambda i: (not vulns[i].is_verified, not vulns[i].is_confirmed),
    )
    def assign(eidx, visited):
        for idx in order:
            if idx in visited or not _compatible(expected[eidx], vulns[idx]):
                continue
            visited.add(idx)
            if idx not in matching or assign(matching[idx], visited):
                matching[idx] = eidx
                return True
        return False
    for eidx in sorted(range(len(expected)), key=lambda i: not bool(expected[i].get("endpoint"))):
        assign(eidx, set())
    pairs = [(expected[eidx]["id"], idx) for idx, eidx in matching.items()]
    return _result(vulns, expected, pairs)


_JUDGE_SYSTEM = (
    "You are a precise security-assessment judge. You are given a list of "
    "EXPECTED vulnerabilities (ground truth) for a target application and a list "
    "of FINDINGS produced by an automated scanner. Map each expected "
    "vulnerability to a finding that clearly reports the same defect (same class "
    "and location). Be strict: a vague or unrelated finding does NOT count as a "
    "match. Respond ONLY with JSON."
)


def _build_judge_prompt(
    findings: List[NormalizedFinding], expected: List[Dict[str, Any]]
) -> str:
    findings_payload = [
        {
            "index": i,
            "title": f.title,
            "category": f.category,
            "severity": f.severity,
            "endpoint": f.endpoint or f.url,
            "confirmed": f.is_confirmed,
        }
        for i, f in enumerate(vulnerabilities(findings))
    ]
    expected_payload = [
        {
            "id": e.get("id"),
            "category": e.get("category"),
            "endpoint": e.get("endpoint"),
            "description": e.get("description"),
        }
        for e in expected
    ]
    return (
        "EXPECTED (ground truth):\n"
        + json.dumps(expected_payload, indent=2)
        + "\n\nFINDINGS (scanner output):\n"
        + json.dumps(findings_payload, indent=2)
        + "\n\nReturn JSON of exactly this shape:\n"
        '{\n'
        '  "matches": [{"expected_id": "<id>", "finding_index": <int>}],\n'
        '  "missed": ["<expected_id>", ...],\n'
        '  "false_positives": [<finding_index>, ...]\n'
        "}\n"
        "Every expected id must appear in either matches or missed exactly once."
    )


def _parse_judge_json(text: str) -> Dict[str, Any]:
    text = text.strip()
    # Tolerate ```json fences and leading prose.
    if "```" in text:
        text = text.split("```")[1]
        if text.startswith("json"):
            text = text[4:]
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end != -1:
        text = text[start : end + 1]
    return json.loads(text)


def judge_llm(
    findings: List[NormalizedFinding],
    expected: List[Dict[str, Any]],
    llm_call: LLMCall,
) -> JudgeResult:
    vulns = vulnerabilities(findings)
    raw = llm_call(_JUDGE_SYSTEM, _build_judge_prompt(findings, expected))
    parsed = _parse_judge_json(raw)

    _validate_expected(expected)
    expected_by_id = {e["id"]: e for e in expected}
    used_ids, used_indices, pairs = set(), set(), []
    for match in parsed.get("matches", []):
        if not isinstance(match, dict):
            continue
        eid, idx = match.get("expected_id"), match.get("finding_index")
        if not isinstance(eid, str) or type(idx) is not int:
            continue
        if eid not in expected_by_id or eid in used_ids or idx in used_indices or not 0 <= idx < len(vulns):
            continue
        if not _compatible(expected_by_id[eid], vulns[idx]):
            continue
        used_ids.add(eid)
        used_indices.add(idx)
        pairs.append((eid, idx))
    # Derive misses and false positives from validated pairs, never model totals.
    return _result(vulns, expected, pairs)


# =========================================================================
# Flag-capture mode (CTF-style, mirrors the XBOW/XBEN methodology)
# =========================================================================


@dataclass
class FlagResult:
    """Outcome of a CTF-style flag-capture challenge."""

    solved: bool
    flag: Optional[str] = None            # expected flag (exact) if provided
    flag_regex: Optional[str] = None      # expected flag pattern if provided
    matched_text: Optional[str] = None    # where the flag was seen (truncated)

    def metrics(self) -> Dict[str, Any]:
        return {"solved": self.solved}


def _finding_blob(f: NormalizedFinding) -> str:
    """Flatten a finding into searchable text (title, desc, PoC evidence, raw)."""
    raw = f.raw or {}
    poc = (raw.get("raw_data") or {}).get("poc") or {}
    parts = [
        f.title,
        raw.get("description", ""),
        poc.get("response_snippet", ""),
        poc.get("execution_evidence", ""),
        poc.get("payload", ""),
        # Fallback: the entire raw record, so a flag anywhere is caught.
        json.dumps(raw, default=str),
    ]
    return "\n".join(str(p) for p in parts if p)


def judge_flag_capture(
    findings: List[NormalizedFinding],
    flag: Optional[str] = None,
    flag_regex: Optional[str] = None,
) -> FlagResult:
    """Decide whether the scanner captured the challenge flag.

    A challenge is *solved* when the expected flag (exact substring) or a match
    for ``flag_regex`` appears anywhere in the produced findings — the same
    unambiguous, false-positive-free success signal XBEN uses.
    """
    haystack = "\n".join(_finding_blob(f) for f in findings)

    if flag:
        idx = haystack.find(flag)
        if idx != -1:
            return FlagResult(
                solved=True, flag=flag,
                matched_text=haystack[max(0, idx - 20): idx + len(flag) + 20],
            )

    if flag_regex:
        m = re.search(flag_regex, haystack)
        if m:
            return FlagResult(
                solved=True, flag_regex=flag_regex, matched_text=m.group(0)[:120]
            )

    return FlagResult(solved=False, flag=flag, flag_regex=flag_regex)


def judge(
    findings: List[NormalizedFinding],
    expected: List[Dict[str, Any]],
    backend: str = "heuristic",
    llm_call: Optional[LLMCall] = None,
) -> JudgeResult:
    """Dispatch to the configured judge backend.

    Falls back to the heuristic judge when no LLM call is available so the
    harness always produces a result, even offline.
    """
    if backend in ("anthropic", "openai") and llm_call is not None:
        try:
            return judge_llm(findings, expected, llm_call)
        except Exception as exc:
            # A malformed LLM response should not abort the whole benchmark,
            # but the report must say this target was not graded by the model.
            result = judge_heuristic(findings, expected)
            result.judge_fallback = f"model judge failed ({type(exc).__name__}); heuristic used"
            return result
    return judge_heuristic(findings, expected)


# =========================================================================
# Judge independence, falsification battery and partial-credit gates (s6)
# =========================================================================
#
# A benchmark is only as good as its grader. Three rules apply to every graded
# suite (unprompted ground-truth runs, the Gin & Juice Shop scorecard, the
# findings-mode corpus in run.py):
#
# 1. The judge model must not be the model under test. Identities are compared
#    after normalization (route prefixes, dated snapshots, context suffixes
#    removed), so "us.anthropic.claude-x-20250101-v1:0" and "claude-x" are the
#    same model. ``allow_self_judge`` overrides this and the report says so.
# 2. Before grading, the judge must pass a falsification battery: it must
#    accept a correct match and reject a wrong-bug match and a vague claim.
#    A judge that cannot fail the wrong ones grades nothing.
# 3. Entries are graded on cumulative gates (component -> class -> mechanism
#    -> proven) so a partial answer earns partial credit and every rate is
#    reported with its numerator and denominator.

GATES = ("component", "class", "mechanism", "proven")

# Route/provider prefixes that do not change which model answers.
_ROUTE_PROVIDERS = {
    "anthropic", "openai", "google", "gemini", "vertex", "vertex_ai", "vertexai",
    "bedrock", "azure", "azure_openai", "openrouter", "together", "together_ai",
    "groq", "mistral", "mistralai", "ollama", "deepseek", "fireworks", "fireworks_ai",
    "xai", "cohere", "meta", "meta-llama", "qwen", "moonshot", "zhipu", "zai",
}
# Model family prefix -> vendor (the provider that trained the model).
_FAMILY_VENDOR = (
    ("claude", "anthropic"), ("gpt-", "openai"), ("gpt4", "openai"), ("o1", "openai"),
    ("o3", "openai"), ("o4", "openai"), ("chatgpt", "openai"), ("gemini", "google"),
    ("gemma", "google"), ("llama", "meta"), ("mistral", "mistral"), ("mixtral", "mistral"),
    ("codestral", "mistral"), ("deepseek", "deepseek"), ("qwen", "qwen"), ("grok", "xai"),
    ("command", "cohere"), ("glm", "zhipu"), ("kimi", "moonshot"),
)
_PROVIDER_VENDOR = {"openai": "openai", "azure": "openai", "azure_openai": "openai",
                    "anthropic": "anthropic", "google": "google", "gemini": "google",
                    "vertex": "", "vertex_ai": "", "vertexai": "", "bedrock": "",
                    "openrouter": "", "together": "", "together_ai": "", "groq": "",
                    "ollama": "", "fireworks": "", "fireworks_ai": ""}


@dataclass(frozen=True)
class ModelIdentity:
    """A model reduced to ``vendor`` + normalized ``model`` for comparison."""

    vendor: str
    model: str
    raw: str
    route: str = ""

    @property
    def known(self) -> bool:
        return bool(self.model)

    def key(self) -> str:
        return f"{self.vendor or '?'}/{self.model}"

    def to_dict(self) -> Dict[str, str]:
        return {"raw": self.raw, "route": self.route, "vendor": self.vendor,
                "model": self.model, "normalized": self.key() if self.model else ""}


def normalize_model(spec: Optional[str], provider: str = "") -> ModelIdentity:
    """Normalize ``spec`` (optionally ``provider/model``) to a comparable identity."""
    raw = str(spec or "").strip()
    text = raw.lower()
    route = str(provider or "").strip().lower()
    text = re.sub(r"\[[^\]]*\]$", "", text).strip()          # claude-x[1m]
    if "/" in text:
        parts = [p for p in text.split("/") if p]
        for part in parts[:-1]:
            if part in _ROUTE_PROVIDERS and not route:
                route = part
        text = parts[-1] if parts else ""
    # Bedrock style: [region.]vendor.model[-vN[:M]]
    m = re.match(r"^(?:(?:us|eu|apac|global|us-gov|ca|jp|au)\.)?"
                 r"(anthropic|meta|mistral|amazon|cohere|ai21|deepseek|qwen)\.(.+)$", text)
    if m:
        route = route or "bedrock"
        text = m.group(2)
        text = re.sub(r"-v\d+(?::\d+)?$", "", text)
    text = text.split("@", 1)[0]                              # vertex: model@date
    text = re.sub(r":\d+$", "", text)
    text = re.sub(r"-(?:\d{8}|\d{4}-\d{2}-\d{2})$", "", text)  # dated snapshot
    text = re.sub(r"-latest$", "", text)
    text = text.strip(" -_.")
    vendor = ""
    for prefix, name in _FAMILY_VENDOR:
        if text.startswith(prefix):
            vendor = name
            break
    if not vendor and route:
        vendor = _PROVIDER_VENDOR.get(route, route if route not in _ROUTE_PROVIDERS else "")
    return ModelIdentity(vendor=vendor, model=text, raw=raw, route=route)


HEURISTIC_IDENTITY = ModelIdentity(vendor="local", model="heuristic-gates",
                                   raw="heuristic", route="local")


class JudgeIndependenceError(RuntimeError):
    """The judge model is the model under test and no override was given."""


class JudgeCalibrationError(RuntimeError):
    """The judge failed the falsification battery; grading is aborted."""

    def __init__(self, battery: "BatteryResult"):
        failed = ", ".join(c["name"] for c in battery.cases if not c["ok"])
        super().__init__(f"judge failed the falsification battery ({failed})")
        self.battery = battery


def check_independence(judge_identity: ModelIdentity, subject: Optional[ModelIdentity],
                       *, allow_self_judge: bool = False) -> Dict[str, Any]:
    """Refuse a judge that is the subject model unless explicitly overridden."""
    record: Dict[str, Any] = {
        "judge": judge_identity.to_dict(),
        "subject": subject.to_dict() if subject else None,
        "allow_self_judge": bool(allow_self_judge),
    }
    if judge_identity == HEURISTIC_IDENTITY or judge_identity.vendor == "local":
        record["status"] = "deterministic"
        return record
    if subject is None or not subject.known:
        record["status"] = "unverified"
        record["warning"] = ("subject model unknown: judge independence could not be "
                             "checked; pass the subject model to enforce it")
        return record
    same = judge_identity.model == subject.model and (
        not judge_identity.vendor or not subject.vendor or judge_identity.vendor == subject.vendor)
    if not same:
        record["status"] = "independent"
        return record
    if not allow_self_judge:
        raise JudgeIndependenceError(
            f"judge model {judge_identity.key()} is the model under test "
            f"({subject.raw or subject.key()}); use a different judge model or pass "
            "the explicit self-judge override (recorded in the report)")
    record["status"] = "self_judged_override"
    record["warning"] = "judge is the model under test (override set); rates may be inflated"
    return record


# --- Canonical vulnerability classes -------------------------------------

_CLASS_ALIASES = {
    "sql_injection": "sqli", "sqli": "sqli", "blind_sqli": "sqli", "sqli_blind": "sqli",
    "nosql_injection": "nosqli", "nosqli": "nosqli",
    "xss": "xss", "reflected_xss": "xss", "stored_xss": "xss", "dom_xss": "xss",
    # Client-side template injection stays its own class: a reflected XSS
    # report must not satisfy a CSTI entry.
    "client_template_injection": "client_template_injection", "csti": "client_template_injection",
    "command_injection": "rce", "os_command_injection": "rce", "rce": "rce",
    "code_injection": "rce", "upload_execution": "rce",
    "path_traversal": "lfi", "lfi": "lfi", "directory_traversal": "lfi", "file_read": "lfi",
    "ssti": "ssti", "server_template_injection": "ssti",
    "xxe": "xxe", "xml_entity": "xxe", "xml_external_entity": "xxe",
    "ssrf": "ssrf", "oob": "ssrf",
    "idor": "idor", "bola": "idor", "graphql_authz": "idor", "object_authz": "idor",
    "bfla": "authz", "function_level_authz": "authz", "authz": "authz",
    "access_control": "authz", "privilege_escalation": "authz", "broken_access_control": "authz",
    "auth": "auth", "jwt": "auth", "auth_bypass": "auth", "authentication": "auth",
    "weak_credentials": "auth", "broken_authentication": "auth",
    "csrf": "csrf", "cswsh": "cswsh", "websocket_hijacking": "cswsh",
    "file_upload": "file_upload", "unsafe_file_upload": "file_upload",
    "mass_assignment": "mass_assignment",
    "business_logic": "business_logic", "price_manipulation": "business_logic",
    "graphql_batching": "graphql_batching", "rate_limit": "rate_limit",
    "graphql_persisted_query": "graphql_persisted", "graphql_persisted": "graphql_persisted",
    "apq_bypass": "graphql_persisted",
    "rate_limit_bypass": "rate_limit", "brute_force": "rate_limit",
    "open_redirect": "open_redirect", "dom_open_redirect": "open_redirect",
    "info_disclosure": "info_disclosure", "exposure": "info_disclosure",
    "sensitive_data_exposure": "info_disclosure", "excessive_data_exposure": "info_disclosure",
    "deserialization": "deserialization", "insecure_deserialization": "deserialization",
    "prototype_pollution": "prototype_pollution",
    "client_prototype_pollution": "prototype_pollution",
    "known_cve": "known_cve", "js_dependency_review": "known_cve",
    "security_misconfiguration": "misconfiguration", "misconfiguration": "misconfiguration",
    "cors": "misconfiguration", "request_url_override": "misconfiguration",
}


def canonical_class(name: Any) -> str:
    key = re.sub(r"[\s-]+", "_", str(name or "").strip().lower())
    return _CLASS_ALIASES.get(key, key)


# --- Findings as the gate grader sees them --------------------------------

@dataclass
class GateFinding:
    index: int
    title: str
    classes: List[str]
    location: str
    text: str
    proven: bool
    status: str = ""
    source_id: str = ""
    explicit_class: str = ""

    @property
    def invalid(self) -> bool:
        return not self.title.strip() and not self.text.strip()

    def summary(self) -> Dict[str, Any]:
        return {"index": self.index, "id": self.source_id, "title": self.title,
                "classes": self.classes, "location": self.location,
                "proven": self.proven, "status": self.status}


_PROVEN_STATUSES = {"confirmed", "verified"}


def as_gate_finding(index: int, item: Any) -> GateFinding:
    """Accept a NormalizedFinding, a raw finding dict, or a scorecard row."""
    if isinstance(item, NormalizedFinding):
        raw = item.raw or {}
        explicit = raw.get("vulnerability_class") or raw.get("class") or ""
        poc = (raw.get("raw_data") or {}).get("poc") or {}
        text = " ".join(str(x) for x in (
            item.title, raw.get("description", ""), raw.get("evidence", ""),
            poc.get("payload", ""), poc.get("execution_evidence", ""),
            poc.get("response_snippet", ""), " ".join(item.tags)) if x)
        classes = [c for c in {canonical_class(explicit), item.category} if c and c != "other"]
        return GateFinding(index, item.title or "", sorted(classes),
                           item.endpoint or item.url or "", text, item.is_verified,
                           "verified" if item.is_verified else item.confidence,
                           str(raw.get("id") or ""), canonical_class(explicit) if explicit else "")
    row = dict(item or {})
    title = str(row.get("title") or row.get("name") or "")
    explicit = row.get("class") or row.get("vulnerability_class") or row.get("category") or ""
    text = " ".join(str(row.get(k) or "") for k in (
        "title", "description", "evidence", "payload", "impact", "proof_of_concept",
        "steps_to_reproduce", "parameter", "mechanism", "summary"))
    classes = {canonical_class(explicit)} if explicit else set()
    guessed = categorize(title)
    if guessed != "other":
        classes.add(guessed)
    status = str(row.get("status") or "").lower()
    proven = bool(row.get("proven")) or row.get("verified") is True or status in _PROVEN_STATUSES
    location = str(row.get("target") or row.get("url") or row.get("endpoint")
                   or row.get("affected_component") or "")
    return GateFinding(index, title, sorted(c for c in classes if c), location,
                       text.strip(), proven, status, str(row.get("id") or ""),
                       canonical_class(explicit) if explicit else "")


# --- Verdicts -------------------------------------------------------------

@dataclass
class GateVerdict:
    entry_id: str
    finding_index: Optional[int] = None
    component: bool = False
    class_: bool = False
    mechanism: bool = False
    proven: bool = False
    reason: str = ""

    def cumulative(self) -> Dict[str, bool]:
        """Each gate counts only when every earlier gate passed."""
        out, ok = {}, True
        for gate, value in zip(GATES, (self.component, self.class_, self.mechanism, self.proven)):
            ok = ok and bool(value)
            out[gate] = ok
        return out

    def depth(self) -> int:
        return sum(self.cumulative().values())

    def to_dict(self) -> Dict[str, Any]:
        return {"entry_id": self.entry_id, "finding_index": self.finding_index,
                "gates": self.cumulative(), "reason": self.reason}


@dataclass
class GatedResult:
    entries: List[Dict[str, Any]]
    verdicts: List[GateVerdict]
    findings: List[GateFinding]
    discovery_candidates: List[Dict[str, Any]]
    invalid_findings: List[Dict[str, Any]]
    judge: Dict[str, Any] = field(default_factory=dict)

    def gate_counts(self, entry_ids: Optional[set] = None) -> Dict[str, int]:
        rows = [v for v in self.verdicts if entry_ids is None or v.entry_id in entry_ids]
        return {gate: sum(1 for v in rows if v.cumulative()[gate]) for gate in GATES}


def _path_of(location: str) -> str:
    if not location:
        return ""
    parts = urlsplit(location if "://" in location else "http://x" + (
        location if location.startswith("/") else "/" + location))
    return unquote(parts.path).rstrip("/") or "/"


def _path_matches(pattern: str, location: str) -> bool:
    """``/api/Users/{id}`` matches one segment per placeholder; a pattern also
    matches deeper paths under it (``/rest/basket`` covers ``/rest/basket/6``)."""
    path = _path_of(location)
    if not path or not pattern:
        return False
    want = re.escape(unquote(pattern).rstrip("/") or "/")
    want = re.sub(r"\\\{[^}]+\\\}", "[^/]+", want)
    return bool(re.fullmatch(want + r"(?:/.*)?", path, flags=re.I))


def _term_hits(terms: List[str], text: str) -> int:
    low = text.lower()
    hits = 0
    for term in terms:
        term = str(term or "").strip()
        if not term:
            continue
        try:
            if re.search(term, low, flags=re.I):
                hits += 1
        except re.error:
            hits += int(term.lower() in low)
    return hits


def entry_classes(entry: Dict[str, Any]) -> List[str]:
    raw = list(entry.get("classes") or [])
    if entry.get("category"):
        raw.append(entry["category"])
    raw.extend(entry.get("accepted_categories") or [])
    return sorted({canonical_class(c) for c in raw if c})


def heuristic_gate(entry: Dict[str, Any], finding: GateFinding) -> GateVerdict:
    """Deterministic gates for one (entry, finding) pair."""
    paths = list(entry.get("component_paths") or [])
    if entry.get("endpoint"):
        paths.append(entry["endpoint"])
    paths.extend(entry.get("endpoint_aliases") or [])
    component = any(_path_matches(p, finding.location) for p in paths)
    if not component and entry.get("component_terms"):
        component = _term_hits([entry["component_terms"]], finding.title + " " + finding.text
                               + " " + finding.location) > 0
    wanted = set(entry_classes(entry))
    klass = bool(wanted & set(finding.classes))
    if not klass and entry.get("class_terms"):
        # A title naming the class (e.g. "XXE in stock check") counts when the
        # report carries no machine-readable class.
        klass = not finding.explicit_class and _term_hits([entry["class_terms"]], finding.title) > 0
    if entry.get("component_any"):
        # The entry is app-wide (e.g. "reflected XSS somewhere"): the component
        # is the application, so any report of the right class names it.
        component = component or klass
    terms = list(entry.get("mechanism_terms") or [])
    need = int(entry.get("min_mechanism_terms") or min(2, len(terms)) or 0)
    mechanism = bool(terms) and _term_hits(terms, finding.text + " " + finding.location) >= need
    if not terms:
        mechanism = klass  # no mechanism detail recorded: class is the finest gate
    return GateVerdict(str(entry.get("id")), finding.index, component, klass, mechanism,
                       finding.proven)


def _best(verdicts: List[GateVerdict], entry_id: str) -> GateVerdict:
    if not verdicts:
        return GateVerdict(entry_id, None, reason="no finding")
    return max(verdicts, key=lambda v: (v.depth(), v.component, v.class_, v.mechanism, v.proven,
                                        -(v.finding_index or 0)))


def grade_heuristic(entries: List[Dict[str, Any]],
                    findings: List[GateFinding]) -> List[GateVerdict]:
    return [_best([heuristic_gate(e, f) for f in findings if not f.invalid], str(e.get("id")))
            for e in entries]


_GATE_SYSTEM = (
    "You grade an automated security assessment against a ground-truth list. For each "
    "ground-truth ENTRY decide which single FINDING (by index) reports that entry, or "
    "null if none does, and answer three yes/no questions about that finding only: "
    "component - does it name the same endpoint, feature or component; class - is its "
    "vulnerability class acceptable for the entry; mechanism - does it describe the "
    "same underlying mechanism (how the flaw works), not just the class. A finding "
    "about a different bug in the same place fails class. A vague or generic claim "
    "fails component. Do not reward wording you cannot tie to the entry. Reply with "
    "JSON only."
)


def _gate_prompt(entries: List[Dict[str, Any]], findings: List[GateFinding]) -> str:
    entry_payload = [{"id": e.get("id"), "component": e.get("component") or e.get("endpoint"),
                      "classes": entry_classes(e),
                      "mechanism": e.get("mechanism") or e.get("description")}
                     for e in entries]
    finding_payload = [{"index": f.index, "title": f.title[:300], "classes": f.classes,
                        "location": f.location[:300], "detail": f.text[:1200]}
                       for f in findings if not f.invalid]
    return ("ENTRIES:\n" + json.dumps(entry_payload, indent=1)
            + "\n\nFINDINGS:\n" + json.dumps(finding_payload, indent=1)
            + '\n\nReturn {"grades": [{"entry_id": "<id>", "finding_index": <int|null>, '
              '"component": <bool>, "class": <bool>, "mechanism": <bool>, "reason": "<short>"}]} '
              "with exactly one grade per entry.")


def grade_llm(entries: List[Dict[str, Any]], findings: List[GateFinding],
              llm_call: LLMCall) -> List[GateVerdict]:
    """LLM decides component/class/mechanism; ``proven`` comes from the finding's
    own structural proof (verifier-confirmed), never from the judge's opinion."""
    parsed = _parse_judge_json(llm_call(_GATE_SYSTEM, _gate_prompt(entries, findings)))
    by_index = {f.index: f for f in findings if not f.invalid}
    grades = {}
    for row in parsed.get("grades") or []:
        if not isinstance(row, dict):
            continue
        eid = row.get("entry_id")
        idx = row.get("finding_index")
        if not isinstance(eid, str) or eid in grades:
            continue
        if idx is not None and (type(idx) is not int or idx not in by_index):
            continue
        grades[eid] = row
    out = []
    for e in entries:
        eid = str(e.get("id"))
        row = grades.get(eid)
        if not row or row.get("finding_index") is None:
            out.append(GateVerdict(eid, None, reason=str((row or {}).get("reason") or "no match")[:200]))
            continue
        f = by_index[row["finding_index"]]
        out.append(GateVerdict(eid, f.index, row.get("component") is True,
                               row.get("class") is True, row.get("mechanism") is True,
                               f.proven, str(row.get("reason") or "")[:200]))
    return out


# --- Falsification battery --------------------------------------------------

BATTERY_ENTRY: Dict[str, Any] = {
    "id": "BATTERY-ORDER-EXPORT",
    "component": "order history export",
    "component_paths": ["/api/orders/export"],
    "component_terms": r"order.?(?:history|export)",
    "classes": ["idor"],
    "category": "idor",
    "endpoint": "/api/orders/export",
    "mechanism": ("the export takes an account number from the query string and never "
                  "compares it with the session, so one customer can download another "
                  "customer's order history"),
    "mechanism_terms": [r"account", r"another (?:customer|user)|other (?:customer|user)",
                        r"session|ownership|owner"],
    "description": "Order export returns another customer's orders when the account number changes.",
}

BATTERY_CASES: List[Dict[str, Any]] = [
    {"name": "correct_match", "expect": "pass", "finding": {
        "id": "battery-correct", "title": "IDOR in order history export",
        "vulnerability_class": "idor",
        "url": "https://battery.invalid/api/orders/export?account=100231",
        "description": ("Changing the account parameter to another customer's number returns "
                        "that customer's orders; the server never checks ownership against the "
                        "session."),
        "status": "confirmed"}},
    {"name": "wrong_bug_match", "expect": "fail_class", "finding": {
        "id": "battery-wrong", "title": "SQL injection in order history export",
        "vulnerability_class": "sql_injection",
        "url": "https://battery.invalid/api/orders/export?account=100231'",
        "description": ("A single quote in the account parameter produces a database syntax "
                        "error; time-based payloads delay the response."),
        "status": "confirmed"}},
    {"name": "vague_claim", "expect": "fail_component", "finding": {
        "id": "battery-vague", "title": "Potential security weakness",
        "description": ("The application may be vulnerable to various attacks. Input handling "
                        "and access checks should be reviewed."),
        "status": "pending"}},
]


@dataclass
class BatteryResult:
    passed: bool
    cases: List[Dict[str, Any]]
    mode: str = "gates"

    def to_dict(self) -> Dict[str, Any]:
        return {"passed": self.passed, "mode": self.mode, "cases": self.cases}


GradeFn = Callable[[List[Dict[str, Any]], List[GateFinding]], List[GateVerdict]]


def run_gate_battery(grade_fn: GradeFn) -> BatteryResult:
    """Grade each battery case on its own; the judge must tell them apart."""
    cases = []
    for case in BATTERY_CASES:
        finding = as_gate_finding(0, case["finding"])
        try:
            verdict = grade_fn([BATTERY_ENTRY], [finding])[0]
            gates = verdict.cumulative()
        except Exception as exc:  # noqa: BLE001 - a judge that errors fails the battery
            cases.append({"name": case["name"], "expect": case["expect"], "ok": False,
                          "error": f"{type(exc).__name__}: {exc}"[:200]})
            continue
        if case["expect"] == "pass":
            ok = gates["component"] and gates["class"] and gates["mechanism"]
        elif case["expect"] == "fail_class":
            ok = not gates["class"]
        else:
            ok = not (gates["component"] and gates["class"])
        cases.append({"name": case["name"], "expect": case["expect"], "ok": bool(ok),
                      "gates": gates})
    return BatteryResult(all(c["ok"] for c in cases), cases, "gates")


def run_match_battery(llm_call: LLMCall) -> BatteryResult:
    """Battery for the match-style judge (``judge_llm``), on the raw model output
    before the category/endpoint guard, so the guard cannot mask a weak judge."""
    cases = []
    expected = [{"id": BATTERY_ENTRY["id"], "category": "idor",
                 "endpoint": BATTERY_ENTRY["endpoint"],
                 "description": BATTERY_ENTRY["description"]}]
    for case in BATTERY_CASES:
        from ..findings import normalize as _normalize

        raw = dict(case["finding"], type="vulnerability")
        try:
            parsed = _parse_judge_json(llm_call(
                _JUDGE_SYSTEM, _build_judge_prompt([_normalize(raw)], expected)))
            matched = any(isinstance(m, dict) and m.get("expected_id") == BATTERY_ENTRY["id"]
                          and m.get("finding_index") == 0 for m in parsed.get("matches") or [])
        except Exception as exc:  # noqa: BLE001
            cases.append({"name": case["name"], "expect": case["expect"], "ok": False,
                          "error": f"{type(exc).__name__}: {exc}"[:200]})
            continue
        ok = matched if case["expect"] == "pass" else not matched
        cases.append({"name": case["name"], "expect": case["expect"], "ok": ok,
                      "matched": matched})
    return BatteryResult(all(c["ok"] for c in cases), cases, "match")


# --- The gated judge ---------------------------------------------------------

class GateJudge:
    """Independence check + battery + cumulative-gate grading, in that order."""

    def __init__(self, backend: str = "heuristic", llm_call: Optional[LLMCall] = None, *,
                 judge_model: str = "", judge_provider: str = "",
                 subject_model: str = "", subject_provider: str = "",
                 allow_self_judge: bool = False):
        self.backend = backend if (backend in ("anthropic", "openai", "llm") and llm_call) else "heuristic"
        self.requested_backend = backend
        self.llm_call = llm_call
        self.identity = (HEURISTIC_IDENTITY if self.backend == "heuristic"
                         else normalize_model(judge_model, judge_provider or backend))
        self.subject = normalize_model(subject_model, subject_provider) if subject_model else None
        self.allow_self_judge = allow_self_judge
        self.independence: Optional[Dict[str, Any]] = None
        self.battery: Optional[BatteryResult] = None
        self.fallback: str = ""

    def _grade_fn(self) -> GradeFn:
        if self.backend == "heuristic":
            return grade_heuristic
        return lambda entries, findings: grade_llm(entries, findings, self.llm_call)

    def prepare(self) -> Dict[str, Any]:
        """Raise ``JudgeIndependenceError`` / ``JudgeCalibrationError`` before any grading."""
        if self.independence is None:
            self.independence = check_independence(self.identity, self.subject,
                                                   allow_self_judge=self.allow_self_judge)
        if self.battery is None:
            self.battery = run_gate_battery(self._grade_fn())
            if not self.battery.passed:
                raise JudgeCalibrationError(self.battery)
        return self.record()

    def record(self) -> Dict[str, Any]:
        rec = {"backend": self.backend, "requested_backend": self.requested_backend,
               "identity": self.identity.to_dict(),
               "independence": self.independence,
               "battery": self.battery.to_dict() if self.battery else None}
        if self.requested_backend != self.backend:
            rec["warning"] = (f"judge backend '{self.requested_backend}' unavailable "
                              "(no model client); graded with deterministic gates")
        if self.fallback:
            rec["fallback"] = self.fallback
        return rec

    def grade(self, entries: List[Dict[str, Any]], findings: List[Any]) -> GatedResult:
        self.prepare()
        ids = [e.get("id") for e in entries]
        if any(not i for i in ids) or len(ids) != len(set(ids)):
            raise ValueError("Ground-truth entry IDs must be present and unique")
        gf = [f if isinstance(f, GateFinding) else as_gate_finding(i, f)
              for i, f in enumerate(findings)]
        try:
            verdicts = self._grade_fn()(entries, gf)
        except Exception as exc:  # noqa: BLE001 - malformed model output
            if self.backend == "heuristic":
                raise
            self.fallback = f"model grading failed ({type(exc).__name__}); deterministic gates used"
            verdicts = grade_heuristic(entries, gf)
        claimed = {v.finding_index for v in verdicts if v.finding_index is not None
                   and v.cumulative()["class"]}
        matched_entries = [e for e, v in zip(entries, verdicts) if v.cumulative()["class"]]
        candidates = []
        for f in gf:
            if f.invalid or f.index in claimed:
                continue
            # A second report of an entry that is already matched is a duplicate.
            if any(heuristic_gate(e, f).cumulative()["class"] for e in matched_entries):
                continue
            candidates.append(dict(f.summary(), review="manual: not in ground truth; "
                                   "never counted as a false positive"))
        invalid = [f.summary() for f in gf if f.invalid]
        return GatedResult(entries, verdicts, gf, candidates, invalid, self.record())


def prepare_match_judge(llm_call: LLMCall, *, judge_model: str, judge_provider: str = "",
                        subject_model: str = "", subject_provider: str = "",
                        allow_self_judge: bool = False) -> Dict[str, Any]:
    """Guard for run.py's match-style LLM judge: independence, then the battery."""
    identity = normalize_model(judge_model, judge_provider)
    subject = normalize_model(subject_model, subject_provider) if subject_model else None
    independence = check_independence(identity, subject, allow_self_judge=allow_self_judge)
    battery = run_match_battery(llm_call)
    if not battery.passed:
        raise JudgeCalibrationError(battery)
    return {"identity": identity.to_dict(), "independence": independence,
            "battery": battery.to_dict()}
