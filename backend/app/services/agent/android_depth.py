"""APK depth ingest: API endpoints, code anchors and static-fact cells (q3).

Called by ``ingest_android_surface`` after the N2/g1 ingest:

* :func:`ingest_endpoints` (blocking, inside the ingest's DB session): every
  endpoint of ``surface["api_endpoints"]`` goes through the organization
  scope check (``target_scope.OrgTargetScope``: never-list, asset rules, RoE,
  inventory exclusions, in-scope assets, extended with this run's scope
  hosts). Third-party SDK hosts and refused hosts are **discovered, not
  tested**: listed on the app asset (``metadata_.android_surface.
  discovered_not_tested``) and in the tool result, never assets or cells.
  In-scope endpoints become ``API_ENDPOINT`` assets (value: the URL
  template; ``discovery_source=android_surface``; capped).
* :func:`seed_depth_cells` (pure, on the engagement brain):

  - **web** cells for in-scope endpoints: ``surface_review`` (does the route
    exist and what does it need), ``authz`` on the endpoint, ``authz`` per
    path placeholder (object reference / IDOR), ``input_boundary`` per
    path / query / body name (injection), ``ssrf`` per input with a URL type
    (``java.net.URL``, ``Uri``, ``HttpUrl``), a URL/host value in the APK's
    URL strings, or a Retrofit ``@Url`` argument (rank 0); a URL-like name
    alone still opens it, ranked 2;
    bounded, with the number left out reported;
  - **code anchors** on the existing app-level review cells (WebView,
    storage, crypto, logging, native / dynamic code): where the calls are,
    with resolved constant arguments and concrete issues;
  - **new android_static cells** for TLS trust, process execution, intents
    and SMS / telephony when the bytecode calls them, and for the static
    facts (signing, backup rules, broad FileProvider paths, task hijacking,
    credential-looking meta-data), with device cells where only a device
    can settle the question.

``AGENT_ANDROID_API_ENDPOINTS`` (default on) turns the endpoint half off.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

logger = logging.getLogger(__name__)

MAX_NEW_ENDPOINT_ASSETS = 200
MAX_DISCOVERED_LISTED = 150
MAX_ENDPOINT_CELLS = 800
MAX_DEPTH_CELLS = 300
MAX_PARAMS_PER_ENDPOINT = 6

_SSRF_NAME = re.compile(r"(?i)(?:^|[_.-])(?:url|uri|link|href|callback|webhook|redirect|return|next|"
                        r"dest|destination|target|image|img|avatar|feed|src|source|proxy|fetch|host|"
                        r"domain|endpoint|file|path)(?:$|[_.-]|url|uri)")
# Code-anchor category -> existing app-level review cell class.
ANCHOR_TO_REVIEW = {"webview": "webview", "insecure_storage": "insecure_storage",
                    "weak_crypto": "weak_crypto", "insecure_logging": "insecure_logging",
                    "dynamic_code": "native_code"}
# Code-anchor categories that get their own static review cell.
ANCHOR_OWN_CELL = {"tls_trust": "insecure_tls", "runtime_exec": "runtime_exec",
                   "implicit_intent": "implicit_intent", "sms_telephony": "sms_telephony"}
DEPTH_TEST_TYPES = ("insecure_tls", "runtime_exec", "implicit_intent", "sms_telephony",
                    "task_hijacking", "backup_rules")


def endpoints_enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_ANDROID_API_ENDPOINTS", True))


# ----------------------------------------------------------------- scope


def load_scope(db: Any, organization_id: int, session_hosts: Iterable[str], session_id: str = ""):
    """The organization's target scope plus this run's scope hosts; None when unreadable.

    The result's ``org_scope`` attribute is the same scope without the run's
    hosts: only a host *it* admits may become an organization asset (an asset
    in scope widens every later run), while a host admitted only through this
    run's scope gets coverage cells but no asset.
    """
    import copy

    from app.services.import_scope import normalize_host
    from app.services.target_scope import OrgTargetScope

    try:
        org_scope = OrgTargetScope.load(db, int(organization_id), session_id or None)
    except Exception as exc:  # rules unreadable: fail closed
        logger.warning("android ingest: scope not loaded (%s)", type(exc).__name__)
        return None
    scope = copy.copy(org_scope)
    scope.base = copy.copy(org_scope.base)
    scope.base.roots = set(org_scope.base.roots)
    scope.base.ips = set(org_scope.base.ips)
    scope.org_scope = org_scope
    for raw in session_hosts or []:
        host = normalize_host(str(raw or "").lstrip("*."))
        if not host:
            continue
        try:
            ipaddress.ip_address(host)
            scope.base.ips.add(host)
        except ValueError:
            scope.base.roots.add(host)
    return scope


def check_host(scope: Any, host: str) -> Tuple[bool, str]:
    if scope is None:
        return False, "the organization's scope could not be checked"
    return scope.check(host)


def org_admits(scope: Any, host: str) -> bool:
    """Whether the organization scope alone (not this run's hosts) admits ``host``."""
    org = getattr(scope, "org_scope", None) if scope is not None else None
    return bool(org is not None and org.check(host)[0])


# -------------------------------------------------------------- endpoints


def ingest_endpoints(db: Any, organization_id: int, scope: Any, surface: Dict[str, Any],
                     app_asset: Any, package: str) -> Dict[str, Any]:
    """API_ENDPOINT assets for in-scope endpoints; the rest discovered-not-tested."""
    from app.models.asset import Asset, AssetStatus, AssetType
    from app.services.import_scope import root_domain

    in_scope: List[Dict[str, Any]] = []
    discovered: List[Dict[str, Any]] = []
    created = 0
    capped = 0
    run_only = 0
    decisions: Dict[str, Tuple[bool, str]] = {}
    org_decisions: Dict[str, bool] = {}
    for ep in surface.get("api_endpoints") or []:
        if not isinstance(ep, dict) or not ep.get("host") or not ep.get("url"):
            continue
        host = str(ep["host"])
        if ep.get("third_party"):
            discovered.append({"url": ep["url"], "method": ep.get("method"),
                               "reason": f"third-party SDK host ({ep.get('sdk')})"})
            continue
        if host not in decisions:
            decisions[host] = check_host(scope, host)
        ok, reason = decisions[host]
        if not ok:
            discovered.append({"url": ep["url"], "method": ep.get("method"), "reason": reason})
            continue
        in_scope.append(ep)
        if host not in org_decisions:
            org_decisions[host] = org_admits(scope, host)
        if not org_decisions[host]:
            run_only += 1  # tested in this run; never an organization asset
            continue
        value = str(ep["url"])[:500]
        row = (db.query(Asset)
               .filter(Asset.organization_id == int(organization_id),
                       Asset.asset_type == AssetType.API_ENDPOINT, Asset.value == value)
               .first())
        if row is None:
            if created >= MAX_NEW_ENDPOINT_ASSETS:
                capped += 1
                continue
            row = Asset(organization_id=int(organization_id), name=value[:255], value=value,
                        asset_type=AssetType.API_ENDPOINT, root_domain=root_domain(host),
                        discovery_source="android_surface", status=AssetStatus.DISCOVERED,
                        in_scope=True,
                        association_reason=f"API endpoint referenced by Android app {package}"[:500],
                        metadata_={})
            db.add(row)
            created += 1
        meta = dict(row.metadata_ or {})
        apps = list(meta.get("seen_in_apps") or [])
        if app_asset is not None and app_asset.id not in apps:
            apps.append(app_asset.id)
        meta.update({"seen_in_apps": apps[-20:], "android_endpoint": {
            "methods": sorted(set((meta.get("android_endpoint") or {}).get("methods") or [])
                              | {str(ep.get("method") or "UNKNOWN")}),
            "origin": ep.get("origin"), "path_params": ep.get("path_params") or [],
            "query": ep.get("query") or [], "static_only": True}})
        row.metadata_ = meta
    db.flush()
    if app_asset is not None:
        meta = dict(app_asset.metadata_ or {})
        surface_meta = dict(meta.get("android_surface") or {})
        surface_meta["discovered_not_tested"] = discovered[:MAX_DISCOVERED_LISTED]
        surface_meta["discovered_not_tested_total"] = len(discovered)
        surface_meta["api_endpoints_in_scope"] = len(in_scope)
        surface_meta["api_endpoints_dropped"] = int(surface.get("api_endpoints_dropped") or 0)
        meta["android_surface"] = surface_meta
        app_asset.metadata_ = meta
        db.flush()
    return {"in_scope": in_scope, "discovered": discovered, "assets_created": created,
            "assets_capped": capped, "run_scope_only": run_only}


# ------------------------------------------------------------------ cells


def _endpoint_cells(brain: Any, endpoints: List[Dict[str, Any]], package: str) -> List[Dict[str, Any]]:
    from app.services.agent.coverage_cells import _new_cell

    out: List[Dict[str, Any]] = []
    for ep in endpoints:
        method = str(ep.get("method") or "UNKNOWN").upper()
        known = method not in ("UNKNOWN", "")
        method = method if known else "GET"
        base_reason = (f"API endpoint from Android app {package} ({ep.get('origin')}; static, never "
                       f"sent{'' if known else '; HTTP method not known from the APK'})")

        def cell(test_type: str, parameter: str = "endpoint", why: str = "") -> None:
            c = _new_cell(brain, method=method, path=ep["path"], host=ep.get("netloc") or ep["host"],
                          identity="anonymous", parameter=parameter, test_type=test_type,
                          source="android_static", reason=(base_reason + (f"; {why}" if why else "")))
            c["android_package"] = package
            c["static_endpoint_url"] = ep["url"]
            out.append(c)

        cell("surface_review", why="confirm the route exists and what it requires")
        cell("authz", why="does the route check the caller")
        url_inputs = set(ep.get("url_params") or [])
        params = sorted([f"path:{p}" for p in ep.get("path_params") or []]
                        + [f"query:{q}" for q in ep.get("query") or []]
                        + [f"body:{f}" for f in ep.get("fields") or []],
                        # URL-typed inputs are never cut by the per-endpoint cap.
                        key=lambda p: p.split(":", 1)[1] not in url_inputs)[:MAX_PARAMS_PER_ENDPOINT]
        for p in ep.get("path_params") or []:
            cell("authz", f"path:{p}", "object reference in the path (IDOR)")
        if ep.get("dynamic_url"):
            # Retrofit @Url: the app passes the whole request URL at run time.
            cell("ssrf", "endpoint", "request URL is a run-time argument (@Url)")
            out[-1]["priority_rank"] = 0
        for p in params:
            cell("input_boundary", p, "injection through this input")
            name = p.split(":", 1)[1]
            if name in url_inputs:
                # s8: evidence first: a URL-typed argument or a URL/host value
                # seen in the APK's own URL strings.
                cell("ssrf", p, "URL-typed or URL-valued input")
                out[-1]["priority_rank"] = 0
            elif _SSRF_NAME.search(name):
                # The name alone only suggests it; keep it, ranked after evidence.
                cell("ssrf", p, "URL-like input name")
                out[-1]["priority_rank"] = 2
    return out


def _anchor_digest(anchors: List[Dict[str, Any]], issues: List[Dict[str, Any]],
                   limit: int = 5) -> List[Dict[str, Any]]:
    rows = []
    for a in sorted(anchors, key=lambda a: (-(a.get("app_callers") or 0), a["api"]))[:limit]:
        rows.append({"api": a["api"], "label": a.get("label"), "call_sites": a.get("call_sites"),
                     "callers": [f"{c['class']}.{c['method']}" for c in (a.get("callers") or [])[:3]],
                     "args": [x["value"] for x in (a.get("args") or [])[:3]]})
    for i in issues[:limit]:
        rows.append({"issue": i["issue"], "where": f"{i.get('class')}.{i.get('method')}",
                     **({"value": i["value"]} if i.get("value") else {})})
    return rows


def _reason_suffix(anchors: List[Dict[str, Any]], issues: List[Dict[str, Any]]) -> str:
    parts = [f"{i['issue']} in {i.get('class')}.{i.get('method')}" for i in issues[:3]]
    for a in anchors[:3]:
        callers = a.get("callers") or []
        if callers:
            parts.append(f"{a['api']} from {callers[0]['class']}.{callers[0]['method']}")
    return "; code: " + ", ".join(parts) if parts else ""


def seed_depth_cells(brain: Any, surface: Dict[str, Any],
                     endpoints: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Seed endpoint web cells and android depth cells; annotate review cells. Idempotent."""
    from app.services.agent.coverage_cells import (
        MAX_COVERAGE_CELLS,
        VECTOR_ANDROID_STATIC,
        VECTOR_DEVICE,
        _new_cell,
        android_cell_host,
        migrate_coverage_cells,
    )

    migrate_coverage_cells(brain)
    app = surface.get("app") or {}
    package = str(app.get("package") or "")
    if not package:
        return {"added": [], "omitted": 0, "annotated": 0}
    host = android_cell_host(package)
    code = surface.get("code_anchors") or {}
    facts = surface.get("static_facts") or {}
    anchors_by_cat: Dict[str, List[Dict[str, Any]]] = {}
    for a in code.get("anchors") or []:
        anchors_by_cat.setdefault(a.get("category"), []).append(a)
    issues_by_cat: Dict[str, List[Dict[str, Any]]] = {}
    for i in sorted(code.get("issues") or [], key=lambda i: bool(i.get("library"))):
        issues_by_cat.setdefault(i.get("category"), []).append(i)
    frameworks = [f["name"] for f in facts.get("frameworks") or []]
    fw_note = (f"; framework {', '.join(frameworks)}: much of the logic is outside DEX"
               if frameworks else "")

    # 1. Annotate existing app-level review cells with their code anchors.
    annotated = 0
    for cell in getattr(brain, "coverage_cells", []) or []:
        if cell.get("host") != host or cell.get("method") != "REVIEW":
            continue
        cats = [c for c, review in ANCHOR_TO_REVIEW.items() if review == cell.get("test_type")]
        anchors = [a for c in cats for a in anchors_by_cat.get(c, [])]
        issues = [i for c in cats for i in issues_by_cat.get(c, [])]
        if not anchors and not issues:
            continue
        cell["code_anchors"] = _anchor_digest(anchors, issues)
        base = str(cell.get("reason") or "").split("; code: ", 1)[0]
        cell["reason"] = (base + _reason_suffix(anchors, issues) + fw_note)[:500]
        annotated += 1

    wanted: List[Dict[str, Any]] = []

    def add(kind: str, path: str, test_type: str, reason: str, *, device: bool = False,
            anchors: Optional[List[Dict[str, Any]]] = None) -> None:
        for vector in (VECTOR_ANDROID_STATIC,) + ((VECTOR_DEVICE,) if device else ()):
            c = _new_cell(brain, method=kind.upper(), path="/" + path.lstrip("/")[:400], host=host,
                          identity="unprivileged_app" if vector == VECTOR_DEVICE else "static",
                          parameter="endpoint", test_type=test_type, source="android_depth",
                          reason=reason[:500], vector=vector)
            if anchors:
                c["code_anchors"] = anchors
            wanted.append(c)

    # 2. Own cells for code categories without an app-level review cell.
    for category, test_type in ANCHOR_OWN_CELL.items():
        anchors = anchors_by_cat.get(category, [])
        issues = issues_by_cat.get(category, [])
        app_anchors = [a for a in anchors if a.get("app_callers")]
        if not issues and not app_anchors:
            continue
        device = test_type == "insecure_tls" and bool(issues)
        add("review", test_type, test_type,
            f"{category.replace('_', ' ')} calls in app code" + _reason_suffix(app_anchors, issues)
            + fw_note, device=device, anchors=_anchor_digest(app_anchors or anchors, issues))
    # native_code review exists only for APKs with libraries or markers; dynamic
    # code loading found in bytecode needs it too.
    if anchors_by_cat.get("dynamic_code") and not any(
            c.get("host") == host and c.get("test_type") == "native_code"
            for c in getattr(brain, "coverage_cells", []) or []):
        dyn = anchors_by_cat["dynamic_code"]
        add("review", "native_code", "native_code",
            "dynamic code loading in bytecode" + _reason_suffix(dyn, issues_by_cat.get("dynamic_code", [])),
            anchors=_anchor_digest(dyn, issues_by_cat.get("dynamic_code", [])))

    # 3. Static facts.
    signing = facts.get("signing") or {}
    for risk in signing.get("risks") or []:
        add("manifest", f"signing/{risk}", "insecure_config",
            {"debug_certificate": "signed with the SDK debug certificate (not a release build)",
             "v1_only_signature": "only the v1 JAR signature, installable below Android 7 "
                                  "(the signature does not cover the whole file)",
             "unsigned": "no signature found"}.get(risk, risk))
    backup = facts.get("backup") or {}
    if backup.get("allow_backup") and backup.get("risks"):
        add("manifest", "backup_rules", "backup_rules",
            "backup exposes app data: " + "; ".join(backup["risks"][:4]), device=True)
    for provider in facts.get("file_providers") or []:
        broad = [p for p in provider.get("paths") or [] if p.get("broad")]
        if not broad:
            continue
        for authority in (provider.get("authorities") or [provider.get("provider")])[:3]:
            add("provider", f"fileprovider/{authority}", "provider_access",
                f"FileProvider {provider.get('provider')} shares broad paths: "
                + ", ".join(f"{p['type']}:{p['path'] or '.'}" for p in broad[:5]), device=True)
    for row in ((facts.get("task_affinity") or {}).get("risks") or [])[:10]:
        add("activity", f"task/{row['activity']}", "task_hijacking",
            f"{row['risk']} on {row['activity']}" + (f" ({row['detail']})" if row.get("detail") else ""),
            device=True)
    for md in facts.get("meta_data") or []:
        if md.get("fingerprint"):
            add("secret", f"metadata/{md['name']}/{md['fingerprint']}", "hardcoded_secret",
                f"manifest meta-data {md['name']} on {md.get('owner')} looks like a credential "
                f"({md.get('redacted')})")

    endpoint_cells = _endpoint_cells(brain, endpoints or [], package) if endpoints else []
    existing = {c.get("id") for c in brain.coverage_cells}
    added: List[Dict[str, Any]] = []
    omitted = 0
    for group, cap in ((wanted, MAX_DEPTH_CELLS), (endpoint_cells, MAX_ENDPOINT_CELLS)):
        taken = 0
        for cell in group:
            if cell["id"] in existing:
                continue
            if taken >= cap or len(brain.coverage_cells) >= MAX_COVERAGE_CELLS:
                omitted += 1
                continue
            existing.add(cell["id"])
            brain.coverage_cells.append(cell)
            added.append(cell)
            taken += 1
    return {"added": added, "omitted": omitted, "annotated": annotated}


__all__ = ["ANCHOR_OWN_CELL", "ANCHOR_TO_REVIEW", "DEPTH_TEST_TYPES", "check_host",
           "endpoints_enabled", "ingest_endpoints", "load_scope", "seed_depth_cells"]
