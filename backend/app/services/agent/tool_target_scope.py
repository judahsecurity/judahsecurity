"""Hold the agent's target-taking tools to the run's scope (s3).

The HTTP tools that go through ``assessment_scope.assert_url_in_scope`` are
held to the run's scope already, and since s3 that scope only keeps hosts the
organization's scope covers (``assessment_scope._within_org_scope``). Scanner
CLIs (``execute_*``), platform scan launches (``create_scan``) and the other
tools below take their targets as arguments and do not all pass through that
check, so this gate runs in ``AgentToolManager._execute_impl`` before the
confirmation gate and before anything is sent:

* every target named in the arguments is extracted (flag values such as
  ``-u`` / ``-host`` / ``-d``, ``http(s)://`` tokens, positional hosts of
  scanners that take them, and the ``url`` / ``target`` / ``host`` / ...
  keyword arguments of the other tools);
* a never-listed address or name (cloud metadata, link-local, loopback ...)
  is refused;
* the host must be in the run's scope: a run host, a ``*.`` wildcard entry,
  a name under a run host, or a name under the same registrable domain as a
  run host (recon of the seed's parent domain); a literal IP must be a run
  host or covered by the organization's scope (IP asset / netblock);
* and in every case the organization's scope must cover the host
  (``target_scope.agent_check``), unless a person approved it for this run
  through ``request_network_access``.

Targets in files (``-l hosts.txt``) are not read; the sandbox egress relay
(f1) and Lictor remain the backstop for those. Without an organization
context (CLI, unit tests) or with ``AGENT_RUN_ORG_SCOPE`` off the gate is
skipped.
"""

from __future__ import annotations

import json
import shlex
from typing import Any, Dict, Iterable, List, Optional

# Keyword arguments that name a destination, per tool that sends traffic to it.
_URL_KEYS = ("url", "urls", "target", "targets", "target_url", "endpoint_url", "base_url",
             "host", "domain")
KWARG_TOOLS: Dict[str, tuple] = {
    "create_scan": ("targets",),
    "execute_llm_red_team": ("target_url", "endpoint_url"),
    "client_first_pass": ("target",),
    "check_exposures": ("target",),
    "probe_observed_input_batch": ("target",),
    "scoped_jwt_probe": ("target_url",),
    "scoped_jwt_key_url_probe": ("target_url",),
    "scan_js_urls_for_secrets": ("urls",),
    "scan_js_urls_for_vulns": ("urls",),
    "discover_parameters": ("url",),
    "fetch_lazy_chunks": ("base_url",),
    "scan_js_sinks": ("urls",),
    "extract_js_endpoints": ("urls",),
    "fingerprint_passive_stack": ("url",),
    "check_cve_applicability": ("url",),
    "probe_registry_anonymous": ("host", "url"),
    "bypass_403": ("url",),
    "test_request_smuggling": ("url",),
    "test_cache_poisoning": ("url",),
    "test_race_condition": ("url",),
    "test_saml_sso": ("url",),
    "run_oob_callback_workflow": ("url",),
    "check_test_identity": ("url",),
    "test_authorization_boundary": ("url",),
    "replay_http_request": ("url",),
    # The URL the target server is made to fetch (transport_variant.py also
    # refuses metadata and never-list addresses before anything is sent).
    "inband_ssrf_probe": ("internal_url",),
    "run_hunt_engine": ("target",),
    "spawn_recon_workers": ("target",),
    "fireteam_dispatch": ("targets",),
}

# Flags whose value is the target.
_TARGET_FLAGS = frozenset({
    "-u", "--url", "-url", "-host", "--host", "-target", "--target", "-d", "--domain",
    "-domain", "-h", "--hostname",
})
# Tools where ``-d`` / ``-h`` mean something else (data, help).
_NOT_TARGET_FLAG = {"execute_curl": {"-d", "-h"}, "execute_sqlmap": {"-d", "-h"},
                    "execute_ffuf": {"-d"}, "execute_hydra": {"-d", "-h"},
                    "execute_nmap": {"-d", "-h"}, "execute_masscan": {"-d", "-h"}}
# Flags whose value is never a destination (headers, data, output, wordlists).
_VALUE_FLAGS = frozenset({
    "-H", "--header", "-header", "-A", "--user-agent", "-ua", "--data", "--data-raw",
    "--data-binary", "-b", "--cookie", "-o", "-oX", "-oN", "-oG", "-oA", "-w", "-t",
    "-tags", "-p", "--ports", "-e", "--referer", "-r", "-mc", "-fc", "-fs", "-x",
})
# Scanners that take their targets as positional arguments.
POSITIONAL_TOOLS = frozenset({
    "execute_nmap", "execute_masscan", "execute_testssl", "execute_sslyze", "execute_whatweb",
    "execute_wafw00f", "execute_knockpy", "execute_curl", "execute_wpscan", "execute_nikto",
    "execute_dnsx", "execute_httpx", "execute_naabu", "execute_nuclei", "execute_katana",
})


def _network_tools() -> frozenset:
    from app.services.mcp_direct_guard import NETWORK_TOOLS

    return NETWORK_TOOLS | POSITIONAL_TOOLS | frozenset({
        "execute_subfinder", "execute_subfaster", "execute_tldfinder", "execute_gau",
        "execute_waybackurls", "execute_amass", "execute_gospider", "execute_hakrawler",
    })


def _host(piece: str) -> Optional[str]:
    from app.services.mcp_direct_guard import _host_from_piece

    try:
        return _host_from_piece(piece)
    except Exception:
        return None


def _from_text(text: str, out: List[str]) -> None:
    from app.services.mcp_direct_guard import _URL_RE

    for url in _URL_RE.findall(text or ""):
        if url.lower().startswith(("http://", "https://", "ws://", "wss://")):
            host = _host(url)
            if host:
                out.append(host)


def _walk(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _walk(v)
    elif isinstance(value, (list, tuple, set)):
        for v in value:
            yield from _walk(v)


def extract_cli_targets(tool_name: str, args: str) -> List[str]:
    out: List[str] = []
    text = str(args or "").strip()
    if not text:
        return out
    if text[:1] in ("{", "["):
        try:
            spec = json.loads(text)
        except ValueError:
            spec = None
        if spec is not None:
            if isinstance(spec, dict):
                for key in ("url", "target", "host", "allowed_origin"):
                    if isinstance(spec.get(key), str):
                        host = _host(spec[key])
                        if host:
                            out.append(host)
            for s in _walk(spec):
                _from_text(s, out)
            return out
    try:
        tokens = shlex.split(text)
    except ValueError:
        tokens = text.split()
    skip = _NOT_TARGET_FLAG.get(tool_name, set())
    positional = tool_name in POSITIONAL_TOOLS
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok.startswith("-"):
            flag, eq, value = tok.partition("=")
            if flag in _TARGET_FLAGS and flag not in skip:
                value = value if eq else (tokens[i + 1] if i + 1 < len(tokens) else "")
                for part in value.split(","):
                    host = _host(part)
                    if host:
                        out.append(host)
                i += 1 if eq else 2
                continue
            if flag in _VALUE_FLAGS and not eq:
                i += 2
                continue
            i += 1
            continue
        if tok.lower().startswith(("http://", "https://")):
            host = _host(tok)
            if host:
                out.append(host)
        elif positional:
            for part in tok.split(","):
                host = _host(part)
                if host:
                    out.append(host)
        i += 1
    return out


def extract_targets(tool_name: str, tool_args: Dict[str, Any]) -> List[str]:
    """Hosts / IPs / CIDRs the call would send traffic to (deduplicated)."""
    args = tool_args or {}
    found: List[str] = []
    if tool_name.startswith("execute_") or tool_name in _network_tools():
        found.extend(extract_cli_targets(tool_name, str(args.get("args") or "")))
        for key in _URL_KEYS:
            for s in _walk(args.get(key)):
                host = _host(s)
                if host:
                    found.append(host)
    for key in KWARG_TOOLS.get(tool_name, ()):
        for s in _walk(args.get(key)):
            for piece in str(s).replace(",", " ").split():
                host = _host(piece)
                if host:
                    found.append(host)
    seen, result = set(), []
    for host in found:
        host = host.lower().rstrip(".")
        if host and host not in seen:
            seen.add(host)
            result.append(host)
    return result


def applies(tool_name: str) -> bool:
    return tool_name in KWARG_TOOLS or tool_name.startswith("execute_")


def _registrable(host: str) -> str:
    from app.services.agent.target_gate import registrable_suffix

    labels = host.split(".")
    for i in range(len(labels) - 1):
        candidate = ".".join(labels[i:])
        if registrable_suffix(".".join(labels[i + 1:])):
            return candidate
    return host


def _in_run_scope(host: str, run_hosts: Iterable[str]) -> bool:
    import ipaddress

    from app.services.agent.agent_assets import in_run_scope

    run_hosts = [h for h in run_hosts if h]
    if in_run_scope(host, run_hosts):
        return True
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass
    root = _registrable(host)
    for item in run_hosts:
        item = str(item).lstrip("*.").lower()
        try:
            ipaddress.ip_address(item)
            continue
        except ValueError:
            pass
        if _registrable(item) == root:
            return True
    return False


def refusal(manager, tool_name: str, tool_args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """A tool result refusing the call, or None when every target is in scope."""
    import ipaddress

    from app.services import target_scope

    if not applies(tool_name) or not target_scope.agent_enforced():
        return None
    try:
        from app.services.agent.tools import current_organization_id

        organization_id = current_organization_id.get()
    except Exception:
        organization_id = None
    if organization_id in (None, ""):
        return None
    targets = extract_targets(tool_name, tool_args)
    if not targets:
        return None
    from app.services.agent.assessment_scope import _note_denial, allowed_hosts

    run_hosts = sorted(allowed_hosts(manager))
    grants = getattr(manager, "_scope_grants", None) or {}
    for target in targets:
        reason = None
        never = target_scope.never_refusal(target)
        if never:
            reason = never
        elif target in grants:
            continue
        else:
            ok, why = target_scope.agent_check(organization_id, target)
            if not ok:
                reason = f"outside the organization's approved scope ({why})"
            elif "/" not in target and not _in_run_scope(target, run_hosts):
                try:
                    ipaddress.ip_address(target)
                    continue  # an IP the org scope covers (IP asset / netblock)
                except ValueError:
                    reason = ("not in this run's scope" if run_hosts
                              else "this run has no target scope yet")
        if reason:
            _note_denial(target, f"{tool_name}: {reason}")
            return {
                "success": False,
                "error": "assessment_scope_denied",
                "reason": "external_host",
                "output": (f"Out-of-scope network destination blocked: {tool_name} target "
                           f"{target} is {reason}. Use a target inside the run's scope, or ask "
                           "with request_network_access(host, reason)."),
            }
    return None


__all__ = ["KWARG_TOOLS", "applies", "extract_targets", "refusal"]
