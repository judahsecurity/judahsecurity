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

m3: targets in files (``-l hosts.txt``, ``-iL``, ``-dL``, ``sqlmap -r``,
``ffuf -request``, ``curl -K``, a ``-u`` value naming a file ...) are read by
``target_files`` (only inside the run's workspace, capped) and every target
in them goes through the same checks; the call is rewritten to read a
snapshot of exactly the bytes checked. Proxy and DNS-override flags
(``-x``, ``--proxy``, ``--resolve``, ``--connect-to`` ...) name a destination
too and are checked the same way. Without an organization context (CLI,
unit tests) or with ``AGENT_RUN_ORG_SCOPE`` off the gate is skipped.
"""

from __future__ import annotations

import contextvars
import json
import re
import shlex
from typing import Any, Dict, Iterable, List, Optional, Tuple

# Hosts the gate passed for the tool call being executed (set per call by
# ``refusal``). The platform's Lictor scope hook (``lictor_hook``) accepts
# them, so a host a person approved for the run is not refused a second time.
_call_approved: contextvars.ContextVar = contextvars.ContextVar(
    "tool_target_scope_call_approved", default=frozenset())
# r2: the agent manager of the tool call being executed, so the CLI egress
# proxy of the call can hold scanners to the run's scope (``call_run_scope``).
_call_manager: contextvars.ContextVar = contextvars.ContextVar(
    "tool_target_scope_call_manager", default=None)


def call_run_scope():
    """Blocking: ``(run hosts, approved grant hosts)`` of the tool call being
    executed, or None when the call did not pass the agent gate (direct MCP)."""
    manager = _call_manager.get()
    if manager is None:
        return None
    from app.services.agent.assessment_scope import allowed_hosts

    try:
        hosts = sorted(allowed_hosts(manager))
    except Exception:
        hosts = []
    grants = getattr(manager, "_scope_grants", None) or {}
    return hosts, frozenset(str(g).lower() for g in grants)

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
    "send_raw_http": ("url",),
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
_NOT_TARGET_FLAG = {"execute_curl": {"-d", "-h", "-u"}, "execute_sqlmap": {"-d", "-h"},
                    "execute_ffuf": {"-d"}, "execute_hydra": {"-d", "-h"},
                    "execute_nmap": {"-d", "-h"}, "execute_masscan": {"-d", "-h"}}
# Flags whose value is never a destination (headers, data, output, wordlists).
_VALUE_FLAGS = frozenset({
    "-H", "--header", "-header", "-A", "--user-agent", "-ua", "--data", "--data-raw",
    "--data-binary", "-b", "--cookie", "-o", "-oX", "-oN", "-oG", "-oA", "-w", "-t",
    "-tags", "-p", "--ports", "-e", "--referer", "-r", "-mc", "-fc", "-fs", "-x",
})
# q1: per-tool flags whose value is request data or credentials, never a
# destination (a callback URL in a body is not where this request goes).
_TOOL_VALUE_FLAGS = {"execute_curl": frozenset({
    "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii",
    "--json", "-F", "--form", "--form-string", "-u", "--user", "-T", "--upload-file",
})}
# Flags whose value is where the traffic actually goes (proxy, DNS override).
_REDIRECT_FLAGS = frozenset({
    "-x", "--proxy", "-proxy", "-http-proxy", "--preproxy", "--socks4", "--socks4a",
    "--socks5", "--socks5-hostname", "-proxy-url", "--proxy-url", "-replay-proxy",
    "--doh-url", "--resolve", "--connect-to",
})
_NOT_REDIRECT_FLAG = {"execute_hydra": {"-x"}, "execute_feroxbuster": {"-x"},
                      "execute_httpx": {"-x"}, "execute_sqlmap": {"-x"}}
_EXTRA_REDIRECT_FLAG = {"execute_nuclei": {"-p"}}
_COLON_OUTSIDE_BRACKETS = re.compile(r":(?![^\[]*\])")
# ffuf keywords in the URL host would make the wordlist the target list.
_FUZZ_HOST = re.compile(r"^[a-z][a-z0-9+.-]*://[^/?#]*FUZZ", re.I)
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


def _redirect_hosts(flag: str, value: str) -> List[str]:
    """Destinations named by a proxy / DNS-override flag value. A value that
    names none is returned as-is so the scope check refuses it."""
    value = str(value or "").strip()
    out: List[str] = []
    if flag in ("--resolve", "--connect-to"):
        parts = _COLON_OUTSIDE_BRACKETS.split(value.lstrip("+-"))
        if flag == "--resolve":
            pieces = [parts[0]] + (",".join(parts[2:]).split(",") if len(parts) > 2 else [])
        else:
            pieces = [parts[0]] + ([parts[2]] if len(parts) > 2 and parts[2] else [])
        for piece in pieces:
            piece = piece.strip().strip("[]")
            if piece in ("", "*"):
                continue
            out.append(_host(piece) or piece.lower())
        return out or [value.lower() or flag]
    host = _host(value) or _host(f"http://{value}") if value else None
    return [host or value.lower() or flag]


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
    tool_values = _TOOL_VALUE_FLAGS.get(tool_name, frozenset())
    positional = tool_name in POSITIONAL_TOOLS
    redirect = (_REDIRECT_FLAGS - _NOT_REDIRECT_FLAG.get(tool_name, set())) \
        | _EXTRA_REDIRECT_FLAG.get(tool_name, set())
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok.startswith("-"):
            flag, eq, value = tok.partition("=")
            if flag in redirect:
                value = value if eq else (tokens[i + 1] if i + 1 < len(tokens) else "")
                out.extend(_redirect_hosts(flag, value))
                i += 1 if eq else 2
                continue
            if flag in _TARGET_FLAGS and flag not in skip:
                value = value if eq else (tokens[i + 1] if i + 1 < len(tokens) else "")
                for part in value.split(","):
                    host = _host(part)
                    if host:
                        out.append(host)
                i += 1 if eq else 2
                continue
            if (flag in _VALUE_FLAGS or flag in tool_values) and not eq:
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


def _denied(tool_name: str, target: str, reason: str) -> Dict[str, Any]:
    from app.services.agent.assessment_scope import _note_denial

    _note_denial(target, f"{tool_name}: {reason}")
    return {
        "success": False,
        "error": "assessment_scope_denied",
        "reason": "external_host",
        "output": (f"Out-of-scope network destination blocked: {tool_name} target "
                   f"{target} is {reason}. Use a target inside the run's scope, or ask "
                   "with request_network_access(host, reason)."),
    }


def _file_denied(tool_name: str, reason: str) -> Dict[str, Any]:
    return {
        "success": False,
        "error": "assessment_scope_denied",
        "reason": "target_file",
        "output": (f"Blocked {tool_name}: {reason}. The whole call was refused; every target "
                   "in a target file is checked against the run's scope, and only files in "
                   "this run's workspace are read."),
    }


def cli_tokens(tool_args: Dict[str, Any]) -> Optional[List[str]]:
    """shlex tokens of a CLI ``args`` string (None for JSON specs / no args)."""
    text = str((tool_args or {}).get("args") or "").strip()
    if not text or text[:1] in ("{", "["):
        return None
    try:
        return shlex.split(text)
    except ValueError:
        return text.split()


def file_targets(tool_name: str, tool_args: Dict[str, Any], organization_id, session_id, *,
                 snapshot: bool = True) -> Tuple[List[Any], List[str]]:
    """``(file results, tokens)`` for the target files a CLI call names.
    Raises ``target_files.TargetFileError`` when the call must be refused."""
    from app.services.agent import target_files

    if not tool_name.startswith("execute_"):
        return [], []
    tokens = cli_tokens(tool_args)
    if not tokens:
        return [], []
    skip = frozenset(_NOT_TARGET_FLAG.get(tool_name, set()))
    refs, problem = target_files.find_refs(tool_name, tokens, _TARGET_FLAGS, skip)
    if problem:
        raise target_files.TargetFileError(problem)
    results = [target_files.read_ref(ref, organization_id, session_id, snapshot=snapshot)
               for ref in refs]
    return results, tokens


def _fuzzed_host(tool_name: str, tool_args: Dict[str, Any]) -> bool:
    if tool_name != "execute_ffuf":
        return False
    tokens = cli_tokens(tool_args) or []
    for i, tok in enumerate(tokens):
        flag, eq, value = tok.partition("=")
        if flag in ("-u", "--url", "-url"):
            value = value if eq else (tokens[i + 1] if i + 1 < len(tokens) else "")
            if _FUZZ_HOST.match(value):
                return True
    return False


def _check_one(target: str, organization_id, run_hosts, grants) -> Optional[str]:
    import ipaddress

    from app.services import target_scope

    never = target_scope.never_refusal(target)
    if never:
        return never
    if target in grants:
        return None
    ok, why = target_scope.agent_check(organization_id, target)
    if not ok:
        return f"outside the organization's approved scope ({why})"
    if "/" not in target and not _in_run_scope(target, run_hosts):
        try:
            ipaddress.ip_address(target)
            return None  # an IP the org scope covers (IP asset / netblock)
        except ValueError:
            return "not in this run's scope" if run_hosts else "this run has no target scope yet"
    return None


def refusal(manager, tool_name: str, tool_args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """A tool result refusing the call, or None when every target is in scope.

    When the call names target files they are read and checked, and
    ``tool_args["args"]`` is rewritten to read the checked snapshots."""
    from app.services import target_scope

    _call_approved.set(frozenset())
    _call_manager.set(manager)
    if not applies(tool_name) or not target_scope.agent_enforced():
        return None
    try:
        from app.services.agent.tools import current_organization_id, current_session_id

        organization_id = current_organization_id.get()
        session_id = current_session_id.get()
    except Exception:
        organization_id = session_id = None
    if organization_id in (None, ""):
        return None
    if _fuzzed_host(tool_name, tool_args):
        return _file_denied(tool_name, "a fuzz keyword in the URL host would make the wordlist "
                            "a target list, which cannot be checked (fuzz the path, or vhosts "
                            "with a Host header)")
    from app.services.agent import target_files

    try:
        files, tokens = file_targets(tool_name, tool_args, organization_id, session_id)
    except target_files.TargetFileError as exc:
        return _file_denied(tool_name, str(exc))
    targets = extract_targets(tool_name, tool_args)
    for item in files:
        for host in item.hosts:
            if host not in targets:
                targets.append(host)
    if not targets:
        return None
    from app.services.agent.assessment_scope import allowed_hosts

    run_hosts = sorted(allowed_hosts(manager))
    grants = getattr(manager, "_scope_grants", None) or {}
    for target in targets:
        reason = _check_one(target, organization_id, run_hosts, grants)
        if reason:
            in_file = next((f.ref.value for f in files if target in f.hosts), None)
            if in_file:
                reason = f"{reason} (listed in the target file {in_file})"
            return _denied(tool_name, target, reason)
    if files:
        tool_args["args"] = " ".join(shlex.quote(t) for t in target_files.rewrite(tokens, files))
    _call_approved.set(frozenset(targets))
    return None


def lictor_hook(ctx):
    """Platform replacement for Lictor's ``enforce_scope`` pre-hook (m3).

    Lictor runs in ``MCPServer.call_tool``, the chokepoint every scanner call
    passes, including calls that do not come through the agent's
    ``_execute_impl`` gate. Targets are extracted the way the agent gate does
    (flags, URLs, positional hosts, proxy / DNS-override flags and target
    files); each must be a host the agent gate passed for this very call or be
    covered by the organization's scope (``target_scope.agent_check``: never
    list, rules, RoE, assets, exemptions). Fails closed: an error refuses.
    """
    from aegis_praetorium.lictor import HookResult

    from app.core.config import settings
    from app.services import target_scope

    try:
        if not getattr(settings, "AGENT_ENFORCE_ORG_SCOPE", True) or not target_scope.agent_enforced():
            return HookResult(allowed=True)
        if ctx.org_id in (None, ""):
            return HookResult(allowed=True)
        args = {"args": ctx.args or ""}
        from app.services.agent import target_files

        try:
            files, _tokens = file_targets(ctx.tool_name, args, ctx.org_id, ctx.session_id,
                                          snapshot=False)
        except target_files.TargetFileError as exc:
            return HookResult(allowed=False, reason=f"Lictor blocked {ctx.tool_name}: {exc}")
        targets = extract_targets(ctx.tool_name, args)
        for item in files:
            targets.extend(h for h in item.hosts if h not in targets)
        approved = _call_approved.get()
        for target in targets:
            never = target_scope.never_refusal(target)
            if never:
                reason = never
            elif target in approved:
                continue
            else:
                ok, reason = target_scope.agent_check(ctx.org_id, target)
                if ok:
                    continue
            return HookResult(allowed=False, reason=(
                f"Lictor blocked {ctx.tool_name}: target {target} is outside the "
                f"organization's approved scope ({reason})."))
        return HookResult(allowed=True)
    except Exception as exc:  # fail closed
        return HookResult(allowed=False, reason=(
            f"Lictor blocked {ctx.tool_name}: the scope check failed ({type(exc).__name__})."))


__all__ = ["KWARG_TOOLS", "applies", "extract_targets", "file_targets", "lictor_hook", "refusal"]
