"""Client-side first pass, early in every run.

Client-side issues (AngularJS template injection, DOM open redirect,
prototype pollution) and vulnerable JavaScript libraries were planned in
every Gin & Juice run but only the spa_client specialist ran them, and the
time limit ended runs first. This makes them a bounded, deterministic step,
like the SQLi/XSS first pass:

* Client cells. The JavaScript inventory already seeds coverage cells
  (source ``js_inventory``) for each page and client source with a matching
  sink lead. Each one is leased and probed in the browser with the existing
  harmless marker (``scoped_client_probe_assigned``: ``{{7*7}}`` + nonce for
  template injection, a ``prowl.invalid`` URL for redirects,
  ``__proto__[prowl_<nonce>]`` for prototype pollution). Observed behaviour
  becomes a candidate; the existing client verifier replays it.
* Vulnerable libraries. Each first-party script is fetched once (anonymous
  GET). A version banner (``AngularJS v1.7.7``) in a library with a known
  fixed version below it becomes a ``known_cve`` candidate. Its proof,
  ``library_version``, has the verifier fetch the script again and recompute
  the version and advisories from the banner in that fresh response.

Everything goes through the normal tool path (scope, method policy, request
ceiling, evidence store).
"""

from __future__ import annotations

import logging
import re
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

from app.services.agent.independent_verify import (  # noqa: E402
    submission_error, submit_execution_owned,
)

logger = logging.getLogger(__name__)

CLIENT_CLASSES = frozenset({"dom_open_redirect", "client_template_injection",
                            "client_prototype_pollution"})
MAX_CLIENT_CHECKS = 8
MAX_SCRIPTS = 12
LIBRARY_TEST_TYPE = "vulnerable_js_library"

# (library, display name, banner pattern with the version as group 1)
BANNERS: Tuple[Tuple[str, str, str], ...] = (
    ("angularjs", "AngularJS", r"AngularJS v(\d+\.\d+\.\d+)"),
    ("jquery-ui", "jQuery UI", r"jQuery UI - v(\d+\.\d+\.\d+)"),
    ("jquery", "jQuery", r"jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)"),
    ("lodash", "lodash", r"lodash[\s\S]{0,600}?VERSION\s*=\s*['\"](\d+\.\d+\.\d+)['\"]"),
    ("bootstrap", "Bootstrap", r"Bootstrap v(\d+\.\d+\.\d+)"),
    ("moment", "Moment.js", r"moment\.js[\s\S]{0,60}?version\s*:\s*(\d+\.\d+\.\d+)"),
    ("handlebars", "Handlebars", r"handlebars v(\d+\.\d+\.\d+)"),
)

# library -> [(introduced, fixed, advisory, summary)]; affected when
# introduced <= version < fixed. (9, 9, 9) = no fixed release (end of life).
ADVISORIES: Dict[str, List[Tuple[Tuple[int, ...], Tuple[int, ...], str, str]]] = {
    "angularjs": [((1, 0, 0), (1, 7, 9), "CVE-2019-10768", "prototype pollution via angular.merge"),
                  ((1, 0, 0), (1, 8, 0), "CVE-2020-7676", "XSS through <option> in <select>"),
                  ((1, 0, 0), (9, 9, 9), "CVE-2022-25869",
                   "XSS via <textarea> (AngularJS 1.x is end of life; no fixed release)")],
    "jquery": [((0, 0, 0), (1, 9, 0), "CVE-2012-6708", "XSS via $() selector"),
               ((0, 0, 0), (3, 0, 0), "CVE-2015-9251", "XSS from cross-domain ajax text/javascript"),
               ((0, 0, 0), (3, 4, 0), "CVE-2019-11358", "prototype pollution via $.extend"),
               ((0, 0, 0), (3, 5, 0), "CVE-2020-11022", "XSS via htmlPrefilter")],
    "jquery-ui": [((0, 0, 0), (1, 13, 0), "CVE-2021-41182", "XSS via altField")],
    "lodash": [((0, 0, 0), (4, 17, 12), "CVE-2019-10744", "prototype pollution via defaultsDeep"),
               ((0, 0, 0), (4, 17, 21), "CVE-2021-23337", "command injection via template")],
    "bootstrap": [((0, 0, 0), (3, 4, 0), "CVE-2018-14040", "XSS via data-parent"),
                  ((0, 0, 0), (3, 4, 1), "CVE-2019-8331", "XSS via tooltip data-template"),
                  ((4, 0, 0), (4, 3, 1), "CVE-2019-8331", "XSS via tooltip data-template")],
    "moment": [((0, 0, 0), (2, 19, 3), "CVE-2017-18214", "regular expression denial of service"),
               ((0, 0, 0), (2, 29, 4), "CVE-2022-31129", "regular expression denial of service")],
    "handlebars": [((0, 0, 0), (4, 7, 7), "CVE-2021-23369", "remote code execution via templates")],
}


def _version(text: str) -> Tuple[int, ...]:
    return tuple(int(part) for part in text.split(".")[:3])


def detect_library(body: str) -> Optional[Dict[str, str]]:
    """{library, name, version, banner} from a script's version banner."""
    head = str(body or "")[:200_000]
    for key, name, pattern in BANNERS:
        match = re.search(pattern, head, re.IGNORECASE)
        if match:
            return {"library": key, "name": name, "version": match.group(1),
                    "banner": match.group(0)[:160]}
    return None


def advisories_for(library: str, version: str) -> List[Dict[str, str]]:
    try:
        current = _version(version)
    except ValueError:
        return []
    return [{"id": advisory, "summary": summary}
            for introduced, fixed, advisory, summary in ADVISORIES.get(library, [])
            if introduced <= current < fixed]


def library_finding(body: str) -> Optional[Dict[str, Any]]:
    found = detect_library(body)
    if not found:
        return None
    advisories = advisories_for(found["library"], found["version"])
    return {**found, "advisories": advisories} if advisories else None


# -- the pass ------------------------------------------------------------------------

def _origin(target: str) -> str:
    parts = urlsplit(str(target or ""))
    return f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else ""


def script_urls(capability_map: Any, origin: str) -> List[str]:
    cmap = capability_map if isinstance(capability_map, dict) else {}
    urls: List[str] = []
    for raw in list(cmap.get("js_files") or []) + [
            str(row.get("url") or "") for row in cmap.get("js_sources") or [] if isinstance(row, dict)]:
        url = str(raw or "")
        url = url if "://" in url else urljoin(origin + "/", url.lstrip("/"))
        if _origin(url) == origin and urlsplit(url).path.endswith(".js") and url not in urls:
            urls.append(url.split("#", 1)[0])
    return urls[:MAX_SCRIPTS]


async def check_libraries(manager: Any, target: str, capability_map: Any = None) -> List[Dict[str, Any]]:
    origin = _origin(target)
    found = []
    for url in script_urls(capability_map, origin):
        try:
            result = await manager._http_exchange(
                "GET", url, use_auth_session=False, follow_redirects=False, timeout=20,
                max_response_bytes=1024 * 1024, map_traffic=False)
        except Exception as exc:
            if "budget" in str(exc).lower() or "ceiling" in str(exc).lower():
                break
            continue
        if not (200 <= int((result.get("response") or {}).get("status") or 0) < 300):
            continue
        hit = library_finding(str(result.get("_body_text") or ""))
        if not hit or not result.get("evidence_id"):
            continue
        # One finding per library and version: the same AngularJS 1.7.7 served
        # from five script paths used to publish five rows.
        same = next((row for row in found if (row["name"], row["version"])
                     == (hit["name"], hit["version"])), None)
        if same is not None:
            same["also_at"].append(url)
            continue
        found.append({**hit, "url": url, "evidence_id": str(result["evidence_id"]), "also_at": []})
    return found


async def _submit_library(manager: Any, hit: Dict[str, Any]) -> str:
    ids = ", ".join(a["id"] for a in hit["advisories"])
    try:
        response = await submit_execution_owned(
            manager, 
            title=f"Vulnerable JavaScript dependency: {hit['name']} {hit['version']} ({ids})",
            description=(f"{urlsplit(hit['url']).path} declares {hit['banner']!r}. Known advisories "
                         "for this version: " + "; ".join(f"{a['id']}: {a['summary']}"
                                                         for a in hit["advisories"]) + "."
                         + (" The same version is also served at: "
                            + ", ".join(urlsplit(u).path for u in hit.get("also_at", [])[:10]) + "."
                            if hit.get("also_at") else "")),
            severity="medium", target=hit["url"],
            evidence=f"Anonymous GET {hit['url']} -> 200; banner {hit['banner']!r}",
            specialist="client_first_pass", evidence_ids=[hit["evidence_id"]],
            vulnerability_class="known_cve", proof_marker=hit["banner"])
        error = submission_error(response)
        if error:
            return f"error: {error}"
        _tag(manager, hit["url"], LIBRARY_TEST_TYPE)
        return "submitted"
    except Exception as exc:
        logger.exception("library candidate submission failed")
        return f"error: {type(exc).__name__}"


def _tag(manager: Any, target: str, test_type: str) -> None:
    brain = getattr(manager, "_engagement_brain", None)
    if isinstance(brain, dict):
        for raw in brain.get("candidates") or []:
            if isinstance(raw, dict) and raw.get("target") == target and raw.get("vulnerability_class") == "known_cve":
                raw["test_type"] = test_type


def pending_client_cells(brain: Any) -> List[Dict[str, Any]]:
    """Client cells nobody probed yet; accepts a brain object or its dict."""
    cells = (brain.get("coverage_cells") if isinstance(brain, dict)
             else getattr(brain, "coverage_cells", None)) or []
    return [c for c in cells if isinstance(c, dict) and c.get("source") == "js_inventory"
            and c.get("specialist") == "spa_client" and c.get("test_type") in CLIENT_CLASSES
            and c.get("status") in ("untested", "pending", "open", "")]


async def probe_client_cells(manager: Any, max_checks: int = MAX_CLIENT_CHECKS) -> List[Dict[str, Any]]:
    from app.services.agent.coverage_cells import (
        claim_coverage_cell_leases, release_coverage_cell_lease,
    )
    from app.services.agent.engagement_brain import engagement_brain_from_dict

    results = []
    for _ in range(max_checks):
        brain = engagement_brain_from_dict(getattr(manager, "_engagement_brain", None))
        if not pending_client_cells(brain):
            break
        leases = claim_coverage_cell_leases(
            brain, ["spa_client"], allowed_sources=frozenset({"js_inventory"}),
            allowed_test_types=CLIENT_CLASSES, lease_seconds=180)
        lease = leases.get("spa_client")
        if lease is None:
            break
        manager._engagement_brain = brain.to_dict()
        cell = next(c for c in brain.coverage_cells if c.get("id") == lease.coverage_cell_id)
        try:
            outcome = await manager.scoped_client_probe_assigned(lease.coverage_cell_id, lease.id)
        except Exception as exc:
            outcome = {"success": False, "error": type(exc).__name__}
        observed = bool(outcome.get("behavior_observed"))
        evidence_id = str(outcome.get("evidence_id") or "")
        submission = ""
        if observed and evidence_id:
            submission = await _submit_client(manager, cell, evidence_id)
        brain = engagement_brain_from_dict(getattr(manager, "_engagement_brain", None))
        release_coverage_cell_lease(
            brain, lease, verdict="proven" if observed else "inconclusive",
            evidence_ids=[evidence_id] if evidence_id else [],
            reason=("client behaviour observed in the browser" if observed else
                    f"client first pass: {outcome.get('error') or 'no behaviour observed'}"))
        manager._engagement_brain = brain.to_dict()
        results.append({"cell": lease.coverage_cell_id, "test_type": cell.get("test_type"),
                        "page": cell.get("page_path") or cell.get("path"),
                        "parameter": cell.get("parameter"), "observed": observed,
                        "error": outcome.get("error"), "submission": submission})
        if not outcome.get("success") and "budget" in str(outcome.get("error") or "").lower():
            break
    return results


TITLES = {
    "client_template_injection": "Client-side template injection (AngularJS expression evaluated)",
    "dom_open_redirect": "DOM-based open redirection",
    "client_prototype_pollution": "Client-side prototype pollution",
}


async def _submit_client(manager: Any, cell: Dict[str, Any], evidence_id: str) -> str:
    test_type = str(cell.get("test_type") or "")
    cmap = getattr(manager, "_capability_map", None) or {}
    origin = _origin(str(cmap.get("target") or cmap.get("scope") or ""))
    page = origin + str(cell.get("page_path") or cell.get("path") or "/")
    source = str(cell.get("parameter") or "")
    try:
        response = await submit_execution_owned(
            manager, 
            title=f"{TITLES.get(test_type, test_type)} on {urlsplit(page).path} via {source}",
            description=(f"The browser probe on {source} of {urlsplit(page).path} showed the "
                         f"{test_type.replace('_', ' ')} behaviour with a harmless marker."),
            severity="medium", target=page, evidence=f"Browser probe evidence {evidence_id}",
            specialist="client_first_pass", coverage_cell_id=str(cell.get("id") or ""),
            evidence_ids=[evidence_id], vulnerability_class=test_type)
        error = submission_error(response)
        return f"error: {error}" if error else "submitted"
    except Exception as exc:
        logger.exception("client candidate submission failed")
        return f"error: {type(exc).__name__}"


def libraries_checked(manager: Any, origin: str) -> bool:
    brain = getattr(manager, "_engagement_brain", None)
    return isinstance(brain, dict) and any(
        isinstance(row, dict) and row.get("kind") == "client_first_pass" and row.get("target") == origin
        for row in brain.get("recon_observations") or [])


async def run_client_first_pass(manager: Any, target: str, capability_map: Any = None) -> Dict[str, Any]:
    """Libraries once per origin; client probes on whatever cells are pending."""
    started = time.monotonic()
    origin = _origin(target)
    if not origin:
        return {"success": False, "error": "no_target"}
    libraries: List[Dict[str, Any]] = []
    if not libraries_checked(manager, origin):
        libraries = await check_libraries(manager, target, capability_map)
        for hit in libraries:
            hit["submission"] = await _submit_library(manager, hit)
    client = await probe_client_cells(manager)
    return {"success": True, "origin": origin, "libraries": libraries, "client": client,
            "seconds": round(time.monotonic() - started, 1)}


def format_result(result: Dict[str, Any]) -> str:
    if not result.get("success"):
        return f"Client first pass did not run: {result.get('error')}"
    count = len(result["libraries"])
    lines = [f"Client first pass on {result['origin']} ({result['seconds']}s): "
             f"{count} vulnerable {'library' if count == 1 else 'libraries'}, "
             f"{sum(1 for c in result['client'] if c['observed'])}/{len(result['client'])} "
             "client probes showed behaviour."]
    for hit in result["libraries"]:
        lines.append(f"- {hit['name']} {hit['version']} at {urlsplit(hit['url']).path}: "
                     + ", ".join(a["id"] for a in hit["advisories"]))
    for row in result["client"]:
        lines.append(f"- {row['test_type']} on {row['page']} via {row['parameter']}: "
                     + ("behaviour observed" if row["observed"] else (row.get("error") or "nothing observed")))
    return "\n".join(lines)
