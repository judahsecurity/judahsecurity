"""Scope, Rules of Engagement and policy checks for direct scanner calls.

``POST /mcp/call`` and ``POST /mcp/execute/{tool}`` run the raw scanner tools
(nuclei, naabu, sqlmap, ...) outside any agent run. Before sec3 they ran with
no tenant context at all, so Lictor's scope hook saw no organization and let
every target through. This module is the gate those routes use:

1. **Targets.** Every host, IP, CIDR or URL in the arguments is extracted,
   fail closed: target-list files, proxy and DNS-override flags are refused
   (their targets cannot be checked), and a network tool with no inline
   target is refused.
2. **Scope.** Each target must be an in-scope asset of the caller's
   organization (or a subdomain of one, or an IP inside an in-scope range),
   and pass the organization's Rules of Engagement (``scope_in`` /
   ``scope_out``, and ``restricted_scan_types`` against the tool name).
3. **Policy.** The organization's agent tool-confirmation policy is
   evaluated the way the agent gate does, without creating a pending
   confirmation: ``deny`` refuses; ``confirm`` (from the policy, an
   interception rule, RoE ``requires_agent_confirmation`` or a never-auto
   tool) needs an **admin** caller, whose direct call is the human approval.
   There is no run to pause, so an analyst cannot wait for approval here.

Every decision is written to the platform audit log by the route.
"""

from __future__ import annotations

import ipaddress
import json
import re
import shlex
from dataclasses import dataclass, field
from typing import Any, Iterable, List, Optional
from urllib.parse import urlparse

# Tools that only talk to the target over the network; a call without an
# inline target is refused (the target would be in a file or stdin).
NETWORK_TOOLS = frozenset({
    "execute_nuclei", "execute_naabu", "execute_httpx", "execute_katana", "execute_curl",
    "execute_nmap", "execute_masscan", "execute_ffuf", "execute_whatweb", "execute_wafw00f",
    "execute_testssl", "execute_sslyze", "execute_arjun", "execute_wpscan", "execute_xsstrike",
    "execute_sqlmap", "execute_dalfox", "execute_commix", "execute_hydra", "execute_feroxbuster",
    "execute_nikto", "execute_cmseek", "execute_kiterunner", "execute_browser",
    "execute_deep_crawl", "execute_interceptor", "execute_schemathesis", "execute_astf",
    "execute_janus", "execute_llm_red_team", "execute_wappalyzer", "execute_retirejs",
    "scan_js_urls_for_secrets", "execute_knockpy", "execute_dnsx",
})

# Flags whose value is a file of targets, a request file, or random targets.
_TARGET_SOURCE_FLAGS = frozenset({
    "-l", "-list", "--list", "-iL", "-iR", "-dL", "-hL", "-tL", "-input-file", "--input-file",
    "-target-list", "--target-list", "--includefile", "-df", "-request", "--request",
    "-M", "-m", "-r", "-g", "--bulkfile", "--requestfile", "-stdin", "--stdin",
})
# Flags that send the traffic somewhere else than the named host.
_REDIRECT_FLAGS = frozenset({
    "-x", "--proxy", "-proxy", "-http-proxy", "--preproxy", "--resolve", "--connect-to",
    "--socks4", "--socks4a", "--socks5", "--socks5-hostname", "-proxy-url", "--proxy-url",
    "-replay-proxy", "--doh-url", "--dns-servers",
})
# Per tool, flags above that mean something harmless for that tool.
_FLAG_EXCEPTIONS = {
    "execute_hydra": {"-l", "-x", "-m"},  # login name, password generator, module option
    "execute_curl": {"-r"},  # byte range
    "execute_nmap": {"-r"},  # sequential ports
    "execute_nuclei": {"-m"},
    "execute_ffuf": {"-r", "-m"},  # follow redirects / matcher (ffuf -x is a proxy: kept)
    "execute_feroxbuster": {"-r", "-m", "-x"},  # redirects, methods, extensions
    "execute_dalfox": {"-m"},
    "execute_httpx": {"-x"},  # request methods
    "execute_katana": {"-r"},
    "execute_masscan": {"-r"},
}

# Hostname-shaped tokens with these suffixes are file names, not targets.
_FILE_SUFFIXES = frozenset({
    "txt", "yaml", "yml", "json", "jsonl", "xml", "csv", "lst", "log", "conf", "cfg", "ini",
    "html", "htm", "out", "gnmap", "nmap", "db", "sqlite", "pem", "key", "crt", "toml", "tmpl",
    "tpl", "har", "req", "list", "wordlist", "dic", "zip", "gz", "tar", "rules",
})
_HOST_RE = re.compile(
    r"^(?:\*\.)?((?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62})\.?(?::(\d{1,5}))?(?:/.*)?$",
    re.I,
)
_URL_RE = re.compile(r"[a-z][a-z0-9+.\-]*://[^\s'\"<>,;|]+", re.I)


class DirectCallRefused(Exception):
    """The direct call may not run; ``reason`` is safe to show the caller."""

    def __init__(self, reason: str, *, kind: str = "scope", targets: Iterable[str] = ()):
        super().__init__(reason)
        self.reason = reason
        self.kind = kind
        self.targets = list(targets)


@dataclass
class DirectCallDecision:
    targets: List[str] = field(default_factory=list)
    policy: str = "auto"
    approved_by_admin: bool = False


def _ip_or_net(value: str):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        pass
    if "/" in value:
        try:
            return ipaddress.ip_network(value, strict=False)
        except ValueError:
            return None
    return None


def _host_from_piece(piece: str) -> Optional[str]:
    """The host/IP/CIDR a token names, or None when it names none."""
    p = piece.strip().strip("'\"()[]{}<>").rstrip(".:")
    if not p or p.startswith(("-", "/", "./", "../", "~", "@")):
        return None
    if "://" in p:
        try:
            parsed = urlparse(p)
        except ValueError:
            return p.lower()  # unparsable URL: check it as-is (fails closed)
        host = (parsed.hostname or "").lower()
        return host or None
    net = _ip_or_net(p)
    if net is not None:
        return str(net)
    # host:port and bare IPv4:port
    base = p.split("/", 1)[0]
    if base.count(":") == 1:
        h, _, port = base.partition(":")
        if port.isdigit() and _ip_or_net(h) is not None:
            return str(_ip_or_net(h))
    m = _HOST_RE.match(p)
    if not m:
        return None
    host = m.group(1).lower()
    if host.rsplit(".", 1)[-1] in _FILE_SUFFIXES:
        return None
    return host


def _walk_strings(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _walk_strings(k)
            yield from _walk_strings(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _walk_strings(v)


def extract_targets(tool_name: str, arguments: dict) -> List[str]:
    """Every host, IP, CIDR or URL host in ``arguments``, deduplicated.

    Raises ``DirectCallRefused`` for arguments whose targets cannot be checked.
    """
    exceptions = _FLAG_EXCEPTIONS.get(tool_name, set())
    hosts: List[str] = []

    def add(h: Optional[str]) -> None:
        if h and h not in hosts:
            hosts.append(h)

    texts: List[str] = []
    for key, value in (arguments or {}).items():
        if key == "args" and isinstance(value, str):
            stripped = value.strip()
            if stripped[:1] in ("{", "["):
                try:
                    texts.extend(_walk_strings(json.loads(stripped)))
                    continue
                except ValueError:
                    pass
            try:
                tokens = shlex.split(value)
            except ValueError:
                raise DirectCallRefused("The arguments could not be parsed (unbalanced quotes).",
                                        kind="args")
            for tok in tokens:
                flag = tok.split("=", 1)[0] if tok.startswith("-") else ""
                if flag and flag not in exceptions and (flag in _TARGET_SOURCE_FLAGS
                                                        or flag in _REDIRECT_FLAGS):
                    raise DirectCallRefused(
                        f"Flag {flag} is not allowed on a direct call: its targets or "
                        "destination cannot be checked against scope. Pass every target "
                        "inline, or run the tool from an agent run.", kind="args")
                if flag and "=" in tok:
                    tok = tok.split("=", 1)[1]
                elif flag:
                    continue
                texts.append(tok)
        else:
            texts.extend(_walk_strings(value))

    for text in texts:
        for url in _URL_RE.findall(text):
            add(_host_from_piece(url))
        remainder = _URL_RE.sub(" ", text)
        for piece in re.split(r"[\s,;|=]+", remainder):
            if piece.lower().endswith(":") and not piece[:-1].isdigit():
                continue  # header name such as "Host:"
            add(_host_from_piece(piece))
    return hosts


def _asset_scope_ok(db: Any, organization_id: int, host: str) -> bool:
    """In-scope org asset (or a parent domain), or inside an in-scope IP range."""
    from app.models.asset import Asset
    from app.services.mcp_platform_server import in_scope_host

    target_net = _ip_or_net(host)
    if target_net is None:
        return bool(in_scope_host(db, organization_id, host))
    if isinstance(target_net, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        exact = db.query(Asset.id).filter(Asset.organization_id == organization_id,
                                          Asset.in_scope.is_(True),
                                          Asset.value == str(target_net)).first()
        if exact:
            return True
        target_net = ipaddress.ip_network(f"{target_net}/{target_net.max_prefixlen}")
    rows = db.query(Asset.value).filter(Asset.organization_id == organization_id,
                                        Asset.in_scope.is_(True),
                                        Asset.value.like("%/%")).all()
    for (value,) in rows:
        net = _ip_or_net(str(value or "").strip())
        if isinstance(net, (ipaddress.IPv4Network, ipaddress.IPv6Network)) \
                and net.version == target_net.version and target_net.subnet_of(net):
            return True
    return False


def _roe_tool_problem(roe: dict, tool_name: str) -> Optional[str]:
    """RoE refusals that do not depend on the target."""
    from app.services import roe_service

    if not roe_service.is_enabled(roe):
        return None
    if not roe.get("document_text") and not roe.get("document_hash"):
        return "Rules of Engagement are enabled but no document has been accepted."
    restricted = {str(s).lower() for s in (roe.get("restricted_scan_types") or [])}
    canonical = tool_name[len("execute_"):] if tool_name.startswith("execute_") else tool_name
    if tool_name.lower() in restricted or canonical.lower() in restricted:
        return f"Tool '{tool_name}' is restricted by the Rules of Engagement."
    return None


def _roe_problem(roe: dict, host: str) -> Optional[str]:
    from app.services import roe_service

    if not roe_service.is_enabled(roe):
        return None
    scope_in = [str(r) for r in (roe.get("scope_in") or [])]
    scope_out = [str(r) for r in (roe.get("scope_out") or [])]
    net = _ip_or_net(host)
    if isinstance(net, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        def covers(rule: str) -> bool:
            rnet = _ip_or_net(rule.strip())
            if rnet is None:
                return False
            if not isinstance(rnet, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
                rnet = ipaddress.ip_network(f"{rnet}/{rnet.max_prefixlen}")
            return rnet.version == net.version and net.subnet_of(rnet)

        def overlaps(rule: str) -> bool:
            rnet = _ip_or_net(rule.strip())
            if rnet is None:
                return False
            if not isinstance(rnet, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
                rnet = ipaddress.ip_network(f"{rnet}/{rnet.max_prefixlen}")
            return rnet.version == net.version and net.overlaps(rnet)

        if scope_in and not any(covers(r) for r in scope_in):
            return f"Range '{host}' is not covered by any in-scope rule in the RoE."
        for rule in scope_out:
            if overlaps(rule):
                return f"Range '{host}' overlaps the excluded rule '{rule}'."
        return None
    if scope_in and not any(roe_service._host_matches(host, r) for r in scope_in):
        return f"Target '{host}' is not covered by any in-scope rule in the RoE."
    for rule in scope_out:
        if roe_service._host_matches(host, rule):
            return f"Target '{host}' matches the excluded rule '{rule}'."
    return None


def check_scope(db: Any, organization_id: int, tool_name: str, hosts: List[str]) -> None:
    """Raise ``DirectCallRefused`` unless every host passes asset scope and RoE."""
    from app.services import roe_service

    roe = roe_service.load_roe(db, int(organization_id)) or {}
    tool_problem = _roe_tool_problem(roe, tool_name)
    if tool_problem:
        raise DirectCallRefused(tool_problem, kind="roe", targets=hosts)
    for host in hosts:
        if not _asset_scope_ok(db, int(organization_id), host):
            raise DirectCallRefused(f"{host} is not an in-scope asset of this organization "
                                    "(or a subdomain of one).", kind="scope", targets=[host])
        reason = _roe_problem(roe, host)
        if reason:
            raise DirectCallRefused(reason, kind="roe", targets=[host])


def policy_decision(tool_name: str, arguments: dict, organization_id: int) -> str:
    """The org's confirmation-policy decision for this call: auto, confirm or deny.

    Mirrors ``confirmation_service.gate`` for a call with no run: no session
    controls (turbo, session rules), no autonomous auto-approve, no pending
    confirmation is created.
    """
    from app.services.agent import confirmation_service as cs
    from app.services.agent.interception_rules import evaluate, needs_person
    from app.services.agent.interception_store import rules_for

    policy_cfg = cs._load_policy(organization_id)
    rules = rules_for(policy_cfg, {"turbo": False, "rules": []}, None)
    matched = evaluate(rules, tool_name, arguments) if rules else None
    if matched is not None and matched.action == "deny":
        return "deny"
    rule_confirm = matched is not None and matched.action == "confirm"
    if needs_person(tool_name):
        return "confirm"
    login_crawl = cs._is_login_crawl(tool_name, arguments)
    if not policy_cfg.get("tool_confirmation_enabled", True) and not rule_confirm and not login_crawl:
        return "auto"
    policy_map = policy_cfg.get("tool_confirmation_policy") or {}
    decision = cs._resolve_decision(policy_map, tool_name)
    nuclei_recon = cs._is_bounded_nuclei_recon(tool_name, arguments)
    if (tool_name in cs.SAFE_RECON_TOOLS or nuclei_recon) and decision != "deny" and not login_crawl:
        decision = "auto"
    if matched is not None and matched.action == "allow" and decision == "confirm":
        decision = "auto"
    if decision == "deny":
        return "deny"
    if rule_confirm or login_crawl:
        return "confirm"
    if (decision == "auto" and tool_name not in cs.READONLY_TOOLS
            and tool_name not in cs.SAFE_RECON_TOOLS and not nuclei_recon
            and cs._roe_requires_confirmation(organization_id)):
        return "confirm"
    return decision if decision in ("auto", "confirm") else "confirm"


def _analyst_may_confirm(user: Any) -> bool:
    from app.core.config import settings
    from app.models.user import UserRole

    if not getattr(settings, "MCP_DIRECT_ANALYST_ACTIVE_SCANS", True):
        return False
    return getattr(user, "role", None) in (UserRole.ANALYST, UserRole.ADMIN)


def _needs_person_here(tool_name: str, arguments: dict, organization_id: int) -> bool:
    """True when the confirm comes from a never-auto tool, an org confirm rule or a login crawl."""
    from app.services.agent import confirmation_service as cs
    from app.services.agent.interception_rules import evaluate, needs_person
    from app.services.agent.interception_store import rules_for

    if needs_person(tool_name) or cs._is_login_crawl(tool_name, arguments):
        return True
    if cs._roe_requires_confirmation(organization_id):
        return True  # the engagement's RoE asks for an approver on active tools
    policy_cfg = cs._load_policy(organization_id)
    rules = rules_for(policy_cfg, {"turbo": False, "rules": []}, None)
    matched = evaluate(rules, tool_name, arguments) if rules else None
    return matched is not None and matched.action == "confirm"


def is_admin(user: Any) -> bool:
    from app.models.user import UserRole

    return bool(getattr(user, "is_superuser", False)) or getattr(user, "role", None) == UserRole.ADMIN


def authorize(db: Any, user: Any, tool: Any, arguments: dict) -> DirectCallDecision:
    """Decide whether ``user`` may run ``tool`` with ``arguments`` right now.

    Raises ``DirectCallRefused`` with a reason otherwise.
    """
    org = getattr(user, "organization_id", None)
    if not org:
        raise DirectCallRefused("Direct tool calls need an organization: the targets are "
                                "checked against that organization's scope.", kind="org")
    name = tool.name
    hosts = extract_targets(name, arguments)
    if name in NETWORK_TOOLS and not hosts:
        raise DirectCallRefused(
            f"{name} needs its target inline in the arguments (a host, IP or URL) so it "
            "can be checked against scope.", kind="args")
    check_scope(db, int(org), name, hosts)
    decision = policy_decision(name, arguments, int(org))
    if decision == "deny":
        raise DirectCallRefused(f"Tool '{name}' is denied by the organization's agent policy.",
                                kind="policy")
    admin = is_admin(user)
    if (decision == "confirm" and not admin and _analyst_may_confirm(user)
            and not _needs_person_here(name, arguments, int(org))):
        # The analyst's own direct call is the person's decision for an
        # ordinary active scan (nmap, nuclei, ffuf...). Never-auto tools,
        # explicit org "confirm" rules and login crawls still need an admin.
        return DirectCallDecision(targets=hosts, policy=decision, approved_by_admin=False)
    if decision == "confirm" and not admin:
        raise DirectCallRefused(
            f"Tool '{name}' needs a person's approval under the organization's policy. Outside "
            "an agent run there is no approval step, so only an admin may call it directly; "
            "or run it from an agent session, where it waits for approval.", kind="policy")
    return DirectCallDecision(targets=hosts, policy=decision,
                              approved_by_admin=decision == "confirm" and admin)


__all__ = ["DirectCallDecision", "DirectCallRefused", "NETWORK_TOOLS", "authorize", "check_scope",
           "extract_targets", "is_admin", "policy_decision"]
