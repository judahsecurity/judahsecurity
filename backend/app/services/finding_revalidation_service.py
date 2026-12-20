"""
Native finding revalidation — replay the original detector / reproduction steps.

Used by the scanner worker for on-demand "Validate finding" without requiring
the Aegis Vanguard Docker image. Strategies:

  1. Nuclei findings  → re-run the matched template against the live target
  2. Port / network   → TCP (and light HTTP) probes of claimed host:ports
  3. Agent / manual   → parse steps_to_reproduce, evidence, and description for
                        URLs / host:port pairs, then re-probe those endpoints

Returns a verdict dict compatible with FindingValidation / handle_validate_finding.

Scope (q5): every probe goes only to targets inside the finding's
organization scope (``target_scope.OrgTargetScope``: never-list, asset rules,
RoE, in-scope assets). HTTP probes use the pinned, scope-checked transport
(``target_scope.scoped_client_kwargs``), never environment proxies, and follow
redirects by hand with every hop checked. Without an organization, or when
its scope cannot be read, nothing is probed and the verdict is
``needs_more_evidence``.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import subprocess
import xml.etree.ElementTree as ET
from typing import Any, Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
_HOSTPORT_RE = re.compile(
    r"\b((?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)"
    r"|(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+))"
    r":(\d{2,5})\b"
)
_PORT_HINT_RE = re.compile(r"(?i)\bports?\s*[:=]?\s*(\d{2,5})\b|\(port\s+(\d{2,5})\)")
_URL_RE = re.compile(r"https?://[^\s\]\)\"'<>]+", re.IGNORECASE)

# Ports where a successful TCP connect alone is weak; try a cheap HTTP GET too.
_HTTPISH_PORTS = {80, 443, 5984, 8080, 8443, 8888, 9200, 9300, 5601, 3000, 5000, 8000, 9443}


def _tcp_open(host: str, port: int, timeout: float = 3.0, *, scope: Any = None) -> bool:
    """Blocking TCP reachability check on a pinned address (x1).

    The scope check is name-level; the name is resolved once here and every
    address judged by the organization's scope pinner (never-list, loopback,
    private addresses the scope does not cover) before the connect, as the
    HTTP probes already were. Without a scope nothing is connected."""
    if scope is None:
        return False
    from app.services.pinned_transport import connect_pinned
    from app.services.target_scope import scope_pinner

    try:
        sock = connect_pinned(scope_pinner(scope, label="revalidation"), host, int(port), timeout)
    except OSError:  # EgressRefused is an OSError too
        return False
    sock.close()
    return True


_PROBE_REDIRECTS = 5
_PROBE_BODY = 512


def _load_scope(finding: dict) -> tuple[Any, str]:
    """Blocking: the finding's organization scope, or ``(None, reason)``."""
    org = finding.get("organization_id")
    if not org:
        return None, "the finding has no organization to check targets against"
    from app.db.database import SessionLocal
    from app.services.target_scope import OrgTargetScope

    db = SessionLocal()
    try:
        return OrgTargetScope.load(db, int(org)), ""
    except Exception as exc:
        logger.warning("revalidation: org scope could not be loaded (%s)", type(exc).__name__)
        return None, f"the organization's scope could not be checked ({type(exc).__name__})"
    finally:
        db.close()


def _scope_refusal(scope: Any, target: Any) -> Optional[str]:
    """Why ``target`` (URL, host:port or host) must not be probed, or None."""
    if scope is None:
        return "no organization scope to check the target against"
    try:
        ok, why = scope.check(target)
    except Exception as exc:  # a scope check that fails refuses
        return f"scope check failed ({type(exc).__name__})"
    return None if ok else (why or "outside the organization's scope")


def _hop_refusal(url: str, scope: Any) -> Optional[str]:
    try:
        parsed = urlparse(url)
    except ValueError:
        return "unparsable redirect target"
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return "redirect target is not an absolute http(s) URL"
    if parsed.username or parsed.password:
        return "redirect target carries credentials"
    return _scope_refusal(scope, url)


def _scope_unavailable(finding: dict, why: str, method: str = "scope_check") -> dict[str, Any]:
    return {
        "verdict": "needs_more_evidence",
        "confidence": "low",
        "is_false_positive": False,
        "still_open": None,
        "logical_mismatch": False,
        "recommended_severity": finding.get("severity") or "info",
        "reasoning": f"Native revalidation sent nothing: {why}.",
        "evidence": "scope_unavailable",
        "template_logic_issue": None,
        "method": method,
        "probes": [],
    }


async def _http_probe(url: str, timeout: float = 5.0, *, scope: Any) -> dict[str, Any]:
    """Cheap unauthenticated GET — enough to confirm Elasticsearch/CouchDB-style exposure.

    Pinned, scope-checked transport; no environment proxies; redirects
    followed by hand (at most five) with every hop checked; at most 512 bytes
    of body read. A 4xx/5xx answer is not ``ok`` (as with urllib before)."""
    import httpx

    from app.services.target_scope import scoped_client_kwargs

    out: dict[str, Any] = {"url": url, "ok": False, "status": None, "snippet": None, "error": None}
    why = _hop_refusal(url, scope)
    if why:
        out["error"] = f"not probed: {why}"[:200]
        out["out_of_scope"] = True
        return out
    try:
        async with httpx.AsyncClient(timeout=timeout, verify=False,  # noqa: S501 — reachability probe
                                     follow_redirects=False, trust_env=False,
                                     **scoped_client_kwargs(scope)) as client:
            current = url
            for hop in range(_PROBE_REDIRECTS + 1):
                async with client.stream("GET", current, headers={
                        "User-Agent": "asm-finding-revalidator/1.0"}) as resp:
                    body = b""
                    async for chunk in resp.aiter_bytes():
                        body += chunk
                        if len(body) >= _PROBE_BODY:
                            break
                    status = resp.status_code
                    location = resp.headers.get("location")
                    final_url = str(resp.url)
                if resp.is_redirect and location:
                    nxt = str(httpx.URL(final_url).join(location))
                    blocked = _hop_refusal(nxt, scope)
                    if blocked:
                        out["redirect_blocked"] = f"redirect to {nxt[:200]} not followed: {blocked}"[:300]
                        break
                    if hop < _PROBE_REDIRECTS:
                        current = nxt
                        continue
                    out["redirect_blocked"] = "too many redirects"
                break
        out["status"] = status
        out["ok"] = status < 400
        out["snippet"] = body[:_PROBE_BODY].decode("utf-8", errors="replace")[:240]
        if not out["ok"]:
            out["error"] = f"HTTP {status}"
    except Exception as e:
        out["error"] = str(e)[:200]
    return out


def _extract_endpoints(finding: dict) -> list[dict[str, Any]]:
    """Collect host:port / URL reproduction points from finding fields."""
    endpoints: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add(host: Optional[str] = None, port: Optional[int] = None, url: Optional[str] = None, source: str = ""):
        if url:
            key = f"url:{url}"
            if key not in seen:
                seen.add(key)
                endpoints.append({"kind": "url", "url": url, "source": source})
            return
        if not host or not port:
            return
        try:
            port_i = int(port)
        except (TypeError, ValueError):
            return
        if port_i < 1 or port_i > 65535:
            return
        host = str(host).strip().rstrip(".")
        key = f"{host}:{port_i}"
        if key in seen:
            return
        seen.add(key)
        endpoints.append({"kind": "tcp", "host": host, "port": port_i, "source": source})

    meta = finding.get("metadata") if isinstance(finding.get("metadata"), dict) else {}
    asset = finding.get("asset")
    target = finding.get("target") or asset
    meta_port = meta.get("port") or meta.get("nuclei_port") or meta.get("dst_port")
    meta_host = meta.get("scanned_ip") or meta.get("host") or meta.get("ip") or asset

    if meta_host and meta_port:
        add(host=str(meta_host).split(":")[0], port=meta_port, source="metadata")

    # target as URL or host:port
    if target:
        t = str(target).strip()
        if "://" in t:
            add(url=t.split()[0], source="target")
            parsed = urlparse(t)
            if parsed.hostname and parsed.port:
                add(host=parsed.hostname, port=parsed.port, source="target")
        else:
            m = _HOSTPORT_RE.search(t)
            if m:
                add(host=m.group(1), port=int(m.group(2)), source="target")
            elif meta_port and t and not t.startswith("["):
                add(host=t.split(":")[0], port=meta_port, source="target+metadata.port")

    if finding.get("affected_component"):
        ac = str(finding["affected_component"])
        for m in _HOSTPORT_RE.finditer(ac):
            add(host=m.group(1), port=int(m.group(2)), source="affected_component")
        for u in _URL_RE.findall(ac):
            add(url=u.rstrip(".,;"), source="affected_component")

    # Free-text blobs: steps, evidence, description (agent findings often list IPs under port headings)
    blobs = [
        ("steps_to_reproduce", finding.get("steps_to_reproduce")),
        ("proof_of_concept", finding.get("proof_of_concept")),
        ("evidence", finding.get("evidence")),
        ("description", finding.get("description")),
    ]
    for source, blob in blobs:
        if not blob:
            continue
        text = str(blob)
        for u in _URL_RE.findall(text):
            add(url=u.rstrip(".,;"), source=source)
        for m in _HOSTPORT_RE.finditer(text):
            add(host=m.group(1), port=int(m.group(2)), source=source)

        # Section parser: "**MySQL (port 3306)**\n- 1.2.3.4"
        current_port: Optional[int] = None
        for line in text.splitlines():
            ph = _PORT_HINT_RE.search(line)
            if ph:
                current_port = int(ph.group(1) or ph.group(2))
            if current_port is None:
                continue
            for ip in _IPV4_RE.findall(line):
                # Skip if line already matched as host:port
                if f"{ip}:{current_port}" in line or re.search(rf"{re.escape(ip)}:\d+", line):
                    continue
                # Prefer IPs on bullet / bare lines near a port heading
                if re.match(r"^\s*[-*•]?\s*\d+\.\d+\.\d+\.\d+\s*$", line) or ip in line:
                    add(host=ip, port=current_port, source=f"{source}:port_section")

    # Cap to keep validation bounded
    return endpoints[:40]


def _split_by_scope(endpoints: list[dict[str, Any]], scope: Any
                    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """``(in_scope, skipped)``: endpoints outside the scope are never probed."""
    kept, skipped = [], []
    for ep in endpoints:
        target = ep["url"] if ep["kind"] == "url" else f"{ep['host']}:{ep['port']}"
        why = _scope_refusal(scope, target)
        if why:
            skipped.append({**ep, "reason": why[:200]})
        else:
            kept.append(ep)
    return kept, skipped


async def _probe_endpoints(endpoints: list[dict[str, Any]], timeout: float = 3.0, *,
                           scope: Any) -> list[dict[str, Any]]:
    results = []
    for ep in endpoints:
        if ep["kind"] == "url":
            http = await _http_probe(ep["url"], timeout=max(timeout, 5.0), scope=scope)
            results.append({**ep, "reachable": bool(http.get("ok")), "http": http})
            continue
        host, port = ep["host"], ep["port"]
        if _scope_refusal(scope, f"{host}:{port}"):
            continue  # _split_by_scope already reported it
        open_ = await asyncio.to_thread(_tcp_open, host, port, timeout, scope=scope)
        row: dict[str, Any] = {**ep, "reachable": open_, "tcp_open": open_}
        if open_ and port in _HTTPISH_PORTS:
            scheme = "https" if port in (443, 8443, 9443) else "http"
            http = await _http_probe(f"{scheme}://{host}:{port}/", timeout=max(timeout, 5.0), scope=scope)
            row["http"] = http
            # For exposure-style findings, any TCP open counts; HTTP success strengthens.
            if http.get("ok"):
                row["reachable"] = True
        results.append(row)
    return results


def _revalidate_port_exposure(finding: dict, endpoints: list[dict[str, Any]], scope: Any = None
                              ) -> dict[str, Any]:
    """Use the same Nmap state check as Ports for scanner-generated findings."""
    metadata = finding.get("metadata") or {}
    tcp_endpoints = [ep for ep in endpoints if ep["kind"] == "tcp"]
    if finding.get("detected_by") == "port_scanner" and metadata.get("port"):
        host = metadata.get("scanned_ip") or finding.get("asset")
        try:
            port = int(metadata["port"])
        except (TypeError, ValueError):
            port = None
        if host and port and 1 <= port <= 65535:
            tcp_endpoints = [{"kind": "tcp", "host": host, "port": port}]
    if not tcp_endpoints:
        return _verdict_from_probes(finding, [], method="nmap_port_verify")

    ep = tcp_endpoints[0]  # Port-scanner findings describe one asset/port.
    host, port = ep["host"], ep["port"]
    protocol = str(metadata.get("protocol") or "tcp").lower()
    if protocol not in ("tcp", "udp"):
        protocol = "tcp"
    cmd = [
        "nmap", "-Pn", "-sT" if protocol == "tcp" else "-sU",
        "--max-retries", "2", "-T4", "-p", str(port), "-oX", "-", "--", host,
    ]
    try:
        if isinstance(ipaddress.ip_address(host), ipaddress.IPv6Address):
            cmd.insert(1, "-6")
    except ValueError:
        pass
    from app.core.subprocess_env import scanner_env
    from app.services import cli_egress

    refused = _scope_refusal(scope, host)
    try:
        if refused:
            raise PermissionError(refused)

        # r2: inside a scoped job, nmap scans the address the name was
        # resolved to and checked against the scope (it cannot be proxied).
        pinned = cli_egress.pin_argv(cmd)
        if pinned.refused:
            raise PermissionError(pinned.refused[0])
        cmd = pinned.argv
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=45,
                                env=scanner_env(cmd))
        if result.returncode != 0:
            raise RuntimeError((result.stderr or "nmap_failed")[:200])
        root = ET.fromstring(result.stdout)
        state = next(
            (p.find("state").get("state") for p in root.findall("./host/ports/port")
             if p.get("portid") == str(port) and p.get("protocol") == protocol
             and p.find("state") is not None),
            "unknown",
        )
    except (PermissionError, cli_egress.EgressRefused) as exc:
        state = "refused"
        error = f"outside the organization's scope ({str(exc)[:200]})"
    except (FileNotFoundError, subprocess.TimeoutExpired, ET.ParseError, RuntimeError) as exc:
        state = "unknown"
        error = type(exc).__name__
    else:
        error = None

    endpoint = f"{host}:{port}/{protocol}"
    if state == "refused":
        verdict, confidence, still_open = "needs_more_evidence", "low", None
        reasoning = f"{host} was not scanned: {error}."
    elif state == "open":
        verdict, confidence, still_open = "confirmed", "high", True
        reasoning = f"Nmap confirms {endpoint} is open from the scanner network."
    elif state in ("filtered", "closed"):
        verdict, confidence, still_open = "false_positive", "high", False
        reasoning = f"Nmap reports {endpoint} as {state}; the claimed internet exposure is not currently confirmed."
    else:
        verdict, confidence, still_open = "needs_more_evidence", "low", None
        reasoning = f"Nmap could not determine the current state of {endpoint}."

    return {
        "verdict": verdict,
        "confidence": confidence,
        "is_false_positive": verdict == "false_positive",
        "still_open": still_open,
        "logical_mismatch": False,
        "recommended_severity": finding.get("severity") if still_open else "info",
        "reasoning": reasoning,
        "evidence": f"nmap_state={state}; endpoint={endpoint}",
        "template_logic_issue": None,
        "method": "nmap_port_verify",
        "port_state": state,
        "port_host": host,
        "port": port,
        "protocol": protocol,
        "error": error,
        "endpoint_count": len(tcp_endpoints),
    }


async def revalidate_port_exposure(finding: dict, *, scope: Any = None) -> Optional[dict[str, Any]]:
    """Check the one port claimed by a network exposure finding with Nmap.

    The host must be inside the finding's organization scope (loaded when
    ``scope`` is not given); otherwise nothing is scanned and the port state
    is ``refused``."""
    detected_by = (finding.get("detected_by") or "").lower()
    source_kind = (finding.get("source_kind") or "").lower()
    endpoints = await asyncio.to_thread(_extract_endpoints, finding)
    tcp_endpoints = [ep for ep in endpoints if ep["kind"] == "tcp"]
    if detected_by != "port_scanner" and not (source_kind == "network_service" and len(tcp_endpoints) == 1):
        return None
    if scope is None:
        scope, _why = await asyncio.to_thread(_load_scope, finding)
    verdict = await asyncio.to_thread(_revalidate_port_exposure, finding, endpoints, scope)
    verdict["detected_by"] = detected_by
    verdict["source_kind"] = source_kind
    if detected_by != "port_scanner" and verdict["port_state"] == "open":
        verdict["verdict"] = "needs_more_evidence"
        verdict["confidence"] = "medium"
        verdict["reasoning"] += " The claimed service vulnerability still needs its own reproduction evidence."
    return verdict


def _verdict_from_probes(
    finding: dict,
    probes: list[dict[str, Any]],
    method: str,
) -> dict[str, Any]:
    if not probes:
        return {
            "verdict": "needs_more_evidence",
            "confidence": "low",
            "is_false_positive": False,
            "still_open": None,
            "logical_mismatch": False,
            "recommended_severity": finding.get("severity") or "info",
            "reasoning": (
                "Native revalidation could not extract reproduction endpoints "
                "(host:port / URL) from the finding’s metadata, steps, or evidence."
            ),
            "evidence": "no_endpoints_extracted",
            "template_logic_issue": None,
            "method": method,
            "probes": [],
        }

    open_n = sum(1 for p in probes if p.get("reachable"))
    closed_n = len(probes) - open_n
    open_list = [
        (p.get("url") or f"{p.get('host')}:{p.get('port')}")
        for p in probes if p.get("reachable")
    ]
    closed_list = [
        (p.get("url") or f"{p.get('host')}:{p.get('port')}")
        for p in probes if not p.get("reachable")
    ]

    if open_n == 0:
        return {
            "verdict": "false_positive",
            "confidence": "high" if len(probes) >= 2 else "medium",
            "is_false_positive": True,
            "still_open": False,
            "logical_mismatch": False,
            "recommended_severity": "info",
            "reasoning": (
                f"Re-probed {len(probes)} reproduction endpoint(s) from the original "
                f"detection; none are reachable now (ports closed or URLs gone)."
            ),
            "evidence": f"closed={closed_list[:15]}",
            "template_logic_issue": None,
            "method": method,
            "probes": probes,
        }

    if closed_n == 0 or open_n >= max(1, len(probes) // 2):
        return {
            "verdict": "confirmed",
            "confidence": "high" if closed_n == 0 else "medium",
            "is_false_positive": False,
            "still_open": True,
            "logical_mismatch": False,
            "recommended_severity": finding.get("severity") or "medium",
            "reasoning": (
                f"Re-probed endpoints from the original detection steps: "
                f"{open_n}/{len(probes)} still reachable "
                f"(e.g. {', '.join(open_list[:5])}{'…' if len(open_list) > 5 else ''})."
            ),
            "evidence": f"open={open_list[:20]}; closed={closed_list[:10]}",
            "template_logic_issue": None,
            "method": method,
            "probes": probes,
        }

    return {
        "verdict": "needs_more_evidence",
        "confidence": "medium",
        "is_false_positive": False,
        "still_open": True,
        "logical_mismatch": False,
        "recommended_severity": finding.get("severity") or "medium",
        "reasoning": (
            f"Mixed results on reproduction endpoints ({open_n} open / {closed_n} closed). "
            "Some claimed services still respond; manual review recommended."
        ),
        "evidence": f"open={open_list[:15]}; closed={closed_list[:15]}",
        "template_logic_issue": None,
        "method": method,
        "probes": probes,
    }


async def _revalidate_nuclei(finding: dict, scope: Any = None) -> Optional[dict[str, Any]]:
    template_yaml = finding.get("template_yaml")
    template_id = finding.get("template_id")
    target = finding.get("target") or finding.get("asset")
    if not target:
        return None
    if not template_yaml and not template_id:
        return None
    refused = _scope_refusal(scope, target)
    if refused:
        return _scope_unavailable(finding, f"the target {str(target)[:200]} is outside the "
                                  f"organization's scope ({refused})", method="nuclei_template_replay")

    try:
        from app.services.custom_template_ai import recheck_template_against_target
        from app.services.nuclei_service import NucleiService
    except Exception as e:
        logger.warning("Native nuclei revalidation imports failed: %s", e)
        return None

    # Prefer full YAML when available; otherwise ask nuclei for the template id.
    if template_yaml:
        recheck = await recheck_template_against_target(template_yaml, str(target), timeout_sec=90)
    else:
        svc = NucleiService()
        if not svc.check_installation():
            return {
                "verdict": "needs_more_evidence",
                "confidence": "low",
                "is_false_positive": False,
                "still_open": None,
                "logical_mismatch": False,
                "recommended_severity": finding.get("severity") or "info",
                "reasoning": "Nuclei is not installed on the scanner worker; cannot re-run template.",
                "evidence": "nuclei_not_installed",
                "template_logic_issue": None,
                "method": "nuclei_template_replay",
            }
        scan = await svc.scan_targets(
            targets=[str(target)],
            severity=["critical", "high", "medium", "low", "info"],
            templates=[str(template_id)],
            timeout=90,
        )
        recheck = {
            "ran": True,
            "still_fires": bool(scan.findings),
            "match_count": len(scan.findings or []),
            "error": None,
        }

    if recheck.get("error") and not recheck.get("ran"):
        return {
            "verdict": "needs_more_evidence",
            "confidence": "low",
            "is_false_positive": False,
            "still_open": None,
            "logical_mismatch": False,
            "recommended_severity": finding.get("severity") or "info",
            "reasoning": f"Nuclei re-check failed: {recheck.get('error')}",
            "evidence": str(recheck),
            "template_logic_issue": None,
            "method": "nuclei_template_replay",
            "nuclei_recheck": recheck,
        }

    still = bool(recheck.get("still_fires"))
    if still:
        return {
            "verdict": "confirmed",
            "confidence": "high",
            "is_false_positive": False,
            "still_open": True,
            "logical_mismatch": False,
            "recommended_severity": finding.get("severity") or "medium",
            "reasoning": (
                f"Re-ran nuclei template {template_id or '(inline yaml)'} against "
                f"{target}; it still matches ({recheck.get('match_count', 0)} hit(s))."
            ),
            "evidence": str(recheck),
            "template_logic_issue": None,
            "method": "nuclei_template_replay",
            "nuclei_recheck": recheck,
        }

    return {
        "verdict": "false_positive",
        "confidence": "high",
        "is_false_positive": True,
        "still_open": False,
        "logical_mismatch": False,
        "recommended_severity": "info",
        "reasoning": (
            f"Re-ran nuclei template {template_id or '(inline yaml)'} against "
            f"{target}; it no longer matches (fixed or original match was a false positive)."
        ),
        "evidence": str(recheck),
        "template_logic_issue": None,
        "method": "nuclei_template_replay",
        "nuclei_recheck": recheck,
    }


_PROOF_REPLAY_MAX_BODY = 512 * 1024
_PROOF_REPLAY_TIMEOUT = 20.0
_PROOF_REPLAY_REDIRECTS = 5


def _scope_host(value: str) -> str:
    text = str(value or "").strip().lower()
    host = urlparse(text if "://" in text else f"//{text}").hostname or ""
    return host.rstrip(".")


def _in_asset_scope(url: str, asset_host: str) -> bool:
    host = _scope_host(url)
    return bool(host and asset_host and (host == asset_host or host.endswith("." + asset_host)))


async def _replay_recorded_proof(finding: dict, scope: Any = None) -> Optional[dict[str, Any]]:
    """Replay the proof request bound to the finding; None when none is bound.

    The verdict comes from finding_retest.run_replay: the original request
    and a baseline control, compared with the recorded proof. Only requests to
    the finding's asset (or its subdomains), only safe methods, and only
    unauthenticated proofs: one that needs a test identity is inconclusive
    here and needs an agent retest with that login.
    """
    bindings = finding.get("evidence_bindings") or []
    if not any(isinstance(b, dict) and b.get("role") == "proof" for b in bindings):
        return None
    import httpx

    from app.services.agent.finding_evidence import verify_bindings
    from app.services.agent.finding_retest import run_replay
    from app.services.agent.replay_vault import unseal
    from app.services.target_scope import scoped_client_kwargs

    asset_host = _scope_host(finding.get("asset") or "")
    tampered = verify_bindings({"evidence": {"bindings": bindings}})

    async def send(plan):
        if not _in_asset_scope(plan.url, asset_host):
            return {"skip": f"{_scope_host(plan.url) or plan.url} is outside the finding's asset {asset_host}"}
        refused = _hop_refusal(plan.url, scope)
        if refused:
            return {"skip": f"{_scope_host(plan.url) or plan.url} is outside the organization's scope: {refused}"}
        if plan.identity not in ("", "anonymous"):
            return {"skip": (f"the proof was sent as test identity '{plan.identity}'; the Validate "
                             "button replays only unauthenticated proofs. Ask the agent to retest "
                             f"finding {finding.get('id')} with that login.")}
        url, method, body = plan.url, plan.method, plan.body or None
        headers = {**plan.headers, "User-Agent": plan.headers.get("User-Agent") or "asm-finding-revalidator/1.0"}
        # q5: pinned, scope-checked transport (every hop), no environment proxies.
        async with httpx.AsyncClient(timeout=_PROOF_REPLAY_TIMEOUT, verify=False,  # noqa: S501
                                     follow_redirects=False, trust_env=False,
                                     **scoped_client_kwargs(scope)) as client:
            for _ in range(_PROOF_REPLAY_REDIRECTS + 1):
                async with client.stream(method, url, headers=headers, content=body) as resp:
                    chunks, size = [], 0
                    async for chunk in resp.aiter_bytes():
                        chunks.append(chunk)
                        size += len(chunk)
                        if size >= _PROOF_REPLAY_MAX_BODY:
                            break
                    location = resp.headers.get("location")
                    if resp.is_redirect and location:
                        nxt = str(resp.url.join(location))
                        if not _in_asset_scope(nxt, asset_host) or _hop_refusal(nxt, scope):
                            return {"status": resp.status_code,
                                    "body": b"".join(chunks).decode("utf-8", "replace")}
                        url = nxt
                        if resp.status_code == 303 or (resp.status_code in (301, 302) and method != "HEAD"):
                            method, body = "GET", None
                        continue
                    return {"status": resp.status_code,
                            "body": b"".join(chunks).decode("utf-8", "replace")}
        return {"status": None, "error": "too many redirects"}

    report = await run_replay(bindings, send, unseal=unseal)
    lines = [f"{r['verdict']}: {r['method']} {r['url']} -> {r.get('status')} ({r['reason']})"
             for r in report.proofs]
    lines += [f"control {r['verdict']}: {r['method']} {r['url']} -> {r.get('status')} ({r['reason']})"
              for r in report.controls]
    if tampered:
        lines.insert(0, "WARNING: bound evidence failed its integrity check: " + "; ".join(tampered[:3]))
    base = {
        "method": "recorded_proof_replay",
        "is_false_positive": False,
        "logical_mismatch": False,
        "template_logic_issue": None,
        "recommended_severity": finding.get("severity") or "medium",
        "evidence": "\n".join(lines)[:4000],
        "retest": {"verdict": report.verdict, "reason": report.reason,
                   "proofs": report.proofs, "controls": report.controls},
    }
    if report.verdict == "reproduced" and not tampered:
        return {**base, "verdict": "confirmed", "confidence": "high", "still_open": True,
                "reasoning": "Replayed the recorded proof request: " + report.reason + "."}
    if report.verdict == "fixed" and not tampered:
        # The finding was real (its proof is recorded); the original request
        # no longer works while a normal request does. Confirmed + not open.
        return {**base, "verdict": "confirmed", "confidence": "high", "still_open": False,
                "reasoning": ("Replayed the recorded proof request: " + report.reason
                              + ". The issue appears fixed.")}
    return {**base, "verdict": "needs_more_evidence", "confidence": "low", "still_open": None,
            "reasoning": ("Replayed the recorded proof request, but the result is inconclusive: "
                          + (report.reason if not tampered else "the bound evidence failed its integrity check")
                          + ".")}


# Agent and analyst findings are application-behavior claims (IDOR, injection,
# logic flaws). Scanner exposure findings stay reachability-checkable.
_APPLICATION_DETECTORS = frozenset({"agent", "llm_red_team", "manual"})


def _application_level(detected_by: str, source_kind: str) -> bool:
    """Findings whose truth depends on application behavior, not reachability."""
    return detected_by in _APPLICATION_DETECTORS


async def revalidate_finding(finding: dict, *, scope: Any = None) -> dict[str, Any]:
    """
    Revalidate one finding using scanner-native tools and stored reproduction data.

    ``finding`` is the same payload shape built by handle_validate_finding.
    ``scope`` (an ``OrgTargetScope``) is loaded from the finding's
    ``organization_id`` when not given; without one nothing is probed.
    """
    detected_by = (finding.get("detected_by") or "").lower()
    source_kind = (finding.get("source_kind") or "").lower()

    if scope is None:
        scope, why = await asyncio.to_thread(_load_scope, finding)
        if scope is None:
            verdict = _scope_unavailable(finding, why)
            verdict["detected_by"] = detected_by
            verdict["source_kind"] = source_kind
            return verdict

    # 1) Nuclei / template-based detectors — replay the exact template when possible.
    if finding.get("template_id") or finding.get("template_yaml"):
        nuclei_verdict = await _revalidate_nuclei(finding, scope)
        if nuclei_verdict:
            return nuclei_verdict

    # 2) Findings with a recorded proof request: replay exactly that request
    #    (and its baseline control) instead of guessing from the write-up.
    proof_verdict = await _replay_recorded_proof(finding, scope)
    if proof_verdict:
        proof_verdict["detected_by"] = detected_by
        proof_verdict["source_kind"] = source_kind
        return proof_verdict

    # 3) Port / agent / manual / generic — probe reproduction endpoints from stored steps.
    port_verdict = await revalidate_port_exposure(finding, scope=scope)
    if port_verdict:
        return port_verdict
    endpoints = await asyncio.to_thread(_extract_endpoints, finding)
    endpoints, skipped = _split_by_scope(endpoints, scope)
    method = {
        "network_service": "port_replay",
        "manual": "steps_replay",
        "web": "steps_and_http_replay",
        "secret": "steps_replay",
    }.get(source_kind, "detection_steps_replay")
    if detected_by in ("port_scanner",):
        method = "port_replay"
    elif detected_by in ("agent", "llm_red_team"):
        method = "agent_steps_replay"

    probes = await _probe_endpoints(endpoints, scope=scope)
    if skipped and not probes:
        verdict = _scope_unavailable(
            finding, f"all {len(skipped)} reproduction endpoint(s) are outside the organization's "
            f"scope (e.g. {skipped[0].get('url') or skipped[0].get('host')}: {skipped[0]['reason']})",
            method=method)
    else:
        verdict = _verdict_from_probes(finding, probes, method=method)
    if skipped:
        verdict["skipped_out_of_scope"] = [
            {"target": ep.get("url") or f"{ep.get('host')}:{ep.get('port')}", "reason": ep["reason"]}
            for ep in skipped[:20]]
    if verdict.get("verdict") == "confirmed" and _application_level(detected_by, source_kind):
        # A reachable URL says nothing about whether an IDOR, injection or
        # logic flaw still works. Leave it open for a real retest (auto mode
        # escalates needs_more_evidence to the Vanguard validator).
        verdict.update(
            verdict="needs_more_evidence",
            confidence="low",
            still_open=None,
            reasoning=(
                "The reproduction endpoints still respond, but reachability does not "
                "re-prove an application-level vulnerability. "
                + verdict.get("reasoning", "")
                + " This finding has no recorded proof request to replay, so it cannot "
                "be re-checked exactly; file a fresh finding with its proof if it is "
                "still exploitable (AEGIS_VALIDATOR_MODE=auto escalates to the Vanguard "
                "validator)."
            ),
        )
    verdict["detected_by"] = detected_by
    verdict["source_kind"] = source_kind
    verdict["endpoint_count"] = len(endpoints) + len(skipped)
    return verdict
