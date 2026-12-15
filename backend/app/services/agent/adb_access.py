"""Controlled ADB access to registered Android device endpoints (n7, T57).

Off unless ``AGENT_ADB_ACCESS`` is on (and the sandbox runs isolated).

* **Registry.** An org admin registers endpoints (``AgentAdbEndpoint``): an
  adb server (``mode=server``, normally port 5037, with the device serials it
  may expose) or a device's adb over TCP (``mode=device``, normally 5555).
  ``validate_endpoint`` refuses metadata names / addresses, link-local,
  multicast, unspecified and reserved addresses always, and loopback unless
  ``lab_loopback`` is set with a reason (a lab emulator next to probe-egress).
  Private (LAN) addresses are the normal case and are accepted. Each change,
  and each refusal, is audited.
* **Agent tool ``adb``.** One adb invocation per call (``devices``,
  ``shell``, ``exec_out``, ``logcat``, ``get_state``, ``install``, ``push``,
  ``pull``) on one registered endpoint and serial, run as a sandbox shell job
  whose ``adb`` policy names that exact endpoint. probe-egress's ADB broker
  forwards only what the policy allows (``probe_sandbox/adb_proto.py``).
* **Gate.** ``gate_view`` makes the executor run the existing interception
  gate on what the call will do on the device: a ``shell`` / ``exec_out`` /
  ``logcat`` call is gated as ``adb_shell`` with ``{"command": ...}``, an
  install as ``adb_install``, the rest as ``adb``. The approved command is the
  only one the broker lets through for the job (compared exactly), so a
  command the gate never saw cannot run.
* **Audit.** Every broker decision comes back as ``allow_adb`` / ``deny_adb``
  and goes to the session's egress ledger (``egress_ledger.record_adb``);
  refusals made here before a job is sent are recorded the same way.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import shlex
import socket
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

ADB_TOOLS = ("adb",)
OPS = ("devices", "shell", "exec_out", "logcat", "get_state", "install", "push", "pull")
SHELL_OPS = ("shell", "exec_out", "logcat")
SERIAL_RE = re.compile(r"[A-Za-z0-9._:-]{1,128}")
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}")
METADATA_NAMES = {"metadata.google.internal", "metadata", "metadata.azure.com",
                  "instance-data", "instance-data.ec2.internal"}
METADATA_ADDRESSES = {"169.254.169.254", "169.254.170.2", "fd00:ec2::254", "100.100.100.200"}
MAX_ENDPOINTS_PER_ORG = 50
SANDBOX_PATH_RE = re.compile(r"[A-Za-z0-9._/-]{1,240}")
DEVICE_PATH_RE = re.compile(r"/[A-Za-z0-9._/@+-]{0,400}")

TOOL_DOCS = """
- **adb**: Run one adb operation on an Android device an admin registered for this organization (through the sandbox ADB broker; no other device or host is reachable). Args: **endpoint** (registered endpoint name or id), **op** (devices | shell | exec_out | logcat | get_state | install | push | pull), **serial** (device serial; default the endpoint's only one), **command** (for shell / exec_out: the device command; for logcat: extra logcat args, -d is forced), **path** (install: an .apk in the sandbox task workspace; push: local file; pull: device path), **remote** (push: device path under /data/local/tmp/ or /sdcard/), **timeout** (seconds). Every device command is approved like a sandbox command; reboot, root, remount, tcpip/usb, forwarding and interactive shells are refused. Installs only where the endpoint allows them.
"""


class EndpointRefused(ValueError):
    pass


def enabled() -> bool:
    from app.core.config import settings
    from app.services.agent.custom_probe import custom_probe_mode

    return bool(getattr(settings, "AGENT_ADB_ACCESS", False)) and custom_probe_mode() == "isolated"


def tool_docs() -> str:
    return "\n### Android device access" + TOOL_DOCS if enabled() else ""


# ---------------------------------------------------------------------------
# endpoint validation
# ---------------------------------------------------------------------------

def address_problem(addr: ipaddress._BaseAddress, *, lab_loopback: bool) -> str:
    if getattr(addr, "ipv4_mapped", None):
        addr = addr.ipv4_mapped
    if str(addr) in METADATA_ADDRESSES:
        return "a cloud metadata address"
    if addr.is_loopback:
        return "" if lab_loopback else "a loopback address (allowed only as a lab endpoint with a reason)"
    if addr.version == 4 and (addr.packed[0] == 0 or addr.packed[0] >= 240):
        return "a this-network or reserved address"
    if addr.is_unspecified or addr.is_multicast or addr.is_reserved:
        return "an unspecified, multicast or reserved address"
    if addr.is_link_local:
        return "a link-local address"
    return ""


def _resolve(host: str) -> List[str]:
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return sorted({info[4][0].split("%", 1)[0] for info in infos})


def validate_endpoint(*, name: str, host: str, port: Optional[int] = None, mode: str = "server",
                      serials: Optional[List[str]] = None, lab_loopback: bool = False,
                      reason: str = "", forward_ports: Optional[List[int]] = None,
                      push_prefixes: Optional[List[str]] = None,
                      resolver=None) -> Dict[str, Any]:
    """Normalised endpoint fields, or ``EndpointRefused`` with the reason."""
    name = str(name or "").strip()
    if not NAME_RE.fullmatch(name):
        raise EndpointRefused("name: 1-80 letters, digits, space, dot, dash or underscore")
    mode = str(mode or "server").strip().lower()
    if mode not in ("server", "device"):
        raise EndpointRefused("mode must be server (an adb server) or device (adb over TCP)")
    port = int(port or (5037 if mode == "server" else 5555))
    if not 0 < port < 65536:
        raise EndpointRefused("port must be 1-65535")
    raw_host = str(host or "").strip().lower().rstrip(".")
    if raw_host.startswith("[") and raw_host.endswith("]"):
        raw_host = raw_host[1:-1]
    if not raw_host or len(raw_host) > 253 or "/" in raw_host or "*" in raw_host or " " in raw_host:
        raise EndpointRefused("host must be one host name or IP address")
    if raw_host in METADATA_NAMES or raw_host.endswith(".internal") and "metadata" in raw_host:
        raise EndpointRefused(f"{raw_host} names a metadata service")
    serial_list = [str(s).strip() for s in serials or [] if str(s).strip()]
    if len(serial_list) > 64 or any(not SERIAL_RE.fullmatch(s) for s in serial_list):
        raise EndpointRefused("serials: up to 64 of letters, digits, . _ : -")
    if mode == "server" and not serial_list:
        raise EndpointRefused("an adb server endpoint needs the device serials the agent may use")
    lab_reason = str(reason or "").strip()
    try:
        literal = ipaddress.ip_address(raw_host)
    except ValueError:
        literal = None
    if literal is not None:
        resolved = [str(literal)]
    else:
        if raw_host == "localhost" or raw_host.endswith(".localhost"):
            if not lab_loopback:
                raise EndpointRefused(f"{raw_host} is loopback (allowed only as a lab endpoint)")
        try:
            resolved = (resolver or _resolve)(raw_host)
        except OSError as exc:
            raise EndpointRefused(f"{raw_host} does not resolve ({type(exc).__name__})") from None
        if not resolved:
            raise EndpointRefused(f"{raw_host} does not resolve")
    for address in resolved:
        problem = address_problem(ipaddress.ip_address(address), lab_loopback=lab_loopback)
        if problem:
            raise EndpointRefused(f"{raw_host} is {problem}" if literal is not None
                                  else f"{raw_host} resolves to {address}, {problem}")
    if lab_loopback and len(lab_reason) < 3:
        raise EndpointRefused("a lab (loopback) endpoint needs a reason")
    ports = []
    for p in forward_ports or []:
        if not str(p).isdigit() or not 0 < int(p) < 65536:
            raise EndpointRefused("forward ports must be 1-65535")
        ports.append(int(p))
    prefixes = None
    if push_prefixes is not None:
        prefixes = [str(p).strip() for p in push_prefixes if str(p).strip()][:16]
        if any(not p.startswith("/") or not p.endswith("/") or ".." in p for p in prefixes):
            raise EndpointRefused("push prefixes must be absolute directories ending in /")
    return {"name": name, "host": raw_host, "port": port, "mode": mode, "serials": serial_list,
            "lab_loopback": bool(lab_loopback), "reason": lab_reason, "resolved": resolved[:16],
            "forward_ports": sorted(set(ports)), "push_prefixes": prefixes}


# ---------------------------------------------------------------------------
# storage
# ---------------------------------------------------------------------------

def _iso(value) -> Optional[str]:
    return value.isoformat() + "Z" if value else None


def to_dict(row) -> Dict[str, Any]:
    return {"id": row.id, "organization_id": row.organization_id, "name": row.name,
            "host": row.host, "port": row.port, "mode": row.mode,
            "serials": list(row.serials or []), "allow_install": bool(row.allow_install),
            "forward_ports": list(row.forward_ports or []),
            "push_prefixes": list(row.push_prefixes) if row.push_prefixes is not None else None,
            "lab_loopback": bool(row.lab_loopback), "reason": row.reason or "",
            "resolved": list(row.resolved or []), "enabled": bool(row.enabled),
            "created_by": row.created_by, "created_at": _iso(row.created_at),
            "updated_at": _iso(row.updated_at)}


def list_endpoints(db, organization_id: int) -> List[Dict[str, Any]]:
    from app.models.agent_adb import AgentAdbEndpoint

    rows = (db.query(AgentAdbEndpoint).filter(AgentAdbEndpoint.organization_id == organization_id)
            .order_by(AgentAdbEndpoint.name).all())
    return [to_dict(r) for r in rows]


def get_endpoint(db, organization_id: int, endpoint_id: int):
    from app.models.agent_adb import AgentAdbEndpoint

    return (db.query(AgentAdbEndpoint)
            .filter(AgentAdbEndpoint.organization_id == organization_id,
                    AgentAdbEndpoint.id == endpoint_id).first())


def create_endpoint(db, organization_id: int, fields: Dict[str, Any], *, allow_install: bool,
                    enabled_: bool, actor: str):
    from app.models.agent_adb import AgentAdbEndpoint

    query = db.query(AgentAdbEndpoint).filter(AgentAdbEndpoint.organization_id == organization_id)
    if query.count() >= MAX_ENDPOINTS_PER_ORG:
        raise EndpointRefused(f"at most {MAX_ENDPOINTS_PER_ORG} endpoints per organization")
    if query.filter(AgentAdbEndpoint.name == fields["name"]).first() is not None:
        raise EndpointRefused("an endpoint with this name exists")
    row = AgentAdbEndpoint(organization_id=organization_id, allow_install=bool(allow_install),
                           enabled=bool(enabled_), created_by=actor, **fields)
    db.add(row)
    db.commit()
    db.refresh(row)
    _device_gate_changed(organization_id)
    return row


def update_endpoint(db, row, fields: Dict[str, Any], *, allow_install: bool, enabled_: bool):
    from app.models.agent_adb import AgentAdbEndpoint

    clash = (db.query(AgentAdbEndpoint)
             .filter(AgentAdbEndpoint.organization_id == row.organization_id,
                     AgentAdbEndpoint.name == fields["name"], AgentAdbEndpoint.id != row.id).first())
    if clash is not None:
        raise EndpointRefused("an endpoint with this name exists")
    for key, value in fields.items():
        setattr(row, key, value)
    row.allow_install = bool(allow_install)
    row.enabled = bool(enabled_)
    row.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(row)
    _device_gate_changed(row.organization_id)
    return row


def _device_gate_changed(organization_id: Any) -> None:
    """Endpoints decide whether device coverage cells block completion (g1)."""
    try:
        from app.services.agent import device_gate

        device_gate.invalidate(organization_id)
    except Exception:
        pass


def find_for_org(organization_id: Optional[int], ref: Any) -> Optional[Dict[str, Any]]:
    """An enabled endpoint of the org by id or name (sync; call off the loop)."""
    if not organization_id:
        return None
    from app.db.database import SessionLocal
    from app.models.agent_adb import AgentAdbEndpoint

    db = SessionLocal()
    try:
        query = db.query(AgentAdbEndpoint).filter(
            AgentAdbEndpoint.organization_id == int(organization_id),
            AgentAdbEndpoint.enabled.is_(True))
        text = str(ref or "").strip()
        rows = query.all()
        if not text and len(rows) == 1:
            return to_dict(rows[0])
        for row in rows:
            if text == str(row.id) or text.lower() == row.name.lower():
                return to_dict(row)
        return None
    finally:
        db.close()


# ---------------------------------------------------------------------------
# agent tool: plan, gate view, job policy
# ---------------------------------------------------------------------------

class CallRefused(ValueError):
    pass


def logcat_command(extra_text: str) -> str:
    """The device command for a logcat call: read-only (-d forced)."""
    extra = shlex.split(extra_text) if extra_text.strip() else []
    if any(a in ("-f", "--file", "-r", "--rotate-kbytes", "-c", "--clear", "-G", "--buffer-size")
           or a.startswith(("--file=", "--rotate", "-G")) for a in extra):
        raise CallRefused("logcat may only read (-d is forced; -f, -c and -G are refused)")
    if any(ch in a for a in extra for ch in ";&|`$<>\n"):
        raise CallRefused("logcat arguments may not contain shell operators")
    return " ".join(["logcat"] + ([] if "-d" in extra else ["-d"]) + extra)


def plan(args: Dict[str, Any], endpoint: Dict[str, Any]) -> Dict[str, Any]:
    """Turn a tool call into the adb command line and the job's ADB policy."""
    op = str(args.get("op") or "").strip().lower()
    if op not in OPS:
        raise CallRefused(f"op must be one of {', '.join(OPS)}")
    serials = list(endpoint.get("serials") or [])
    serial = str(args.get("serial") or "").strip()
    if endpoint.get("mode") == "server":
        if not serial and len(serials) == 1:
            serial = serials[0]
        if not serial:
            raise CallRefused(f"serial is required (allowed: {', '.join(serials)})")
        if serial not in serials:
            raise CallRefused(f"device {serial} is not registered on endpoint {endpoint['name']}")
    elif serial and serial not in serials:
        raise CallRefused(f"device {serial} is not registered on endpoint {endpoint['name']}")
    command = str(args.get("command") or "").strip()
    approved: List[str] = []
    allow_install = False
    if op in ("shell", "exec_out"):
        if not command:
            raise CallRefused("command is required (interactive shells are not available)")
        if len(command.encode()) > 4000 or "\x00" in command or "\n" in command:
            raise CallRefused("command must be one line of at most 4000 bytes")
        approved = [command]
        argv = ["shell" if op == "shell" else "exec-out", command]
    elif op == "logcat":
        device_cmd = logcat_command(command)
        approved = [device_cmd]
        argv = ["shell", device_cmd]
    elif op == "install":
        if not endpoint.get("allow_install"):
            raise CallRefused(f"endpoint {endpoint['name']} does not allow app installs")
        path = str(args.get("path") or "")
        if not SANDBOX_PATH_RE.fullmatch(path) or ".." in path.split("/") or not path.endswith(".apk"):
            raise CallRefused("path must be an .apk in the sandbox task workspace")
        allow_install = True
        argv = ["install", "-r", path]
    elif op == "push":
        path, remote = str(args.get("path") or ""), str(args.get("remote") or "")
        if not SANDBOX_PATH_RE.fullmatch(path) or ".." in path.split("/"):
            raise CallRefused("path must be a file in the sandbox task workspace")
        if not DEVICE_PATH_RE.fullmatch(remote) or ".." in remote.split("/"):
            raise CallRefused("remote must be an absolute device path")
        argv = ["push", path, remote]
    elif op == "pull":
        remote = str(args.get("path") or args.get("remote") or "")
        if not DEVICE_PATH_RE.fullmatch(remote) or ".." in remote.split("/"):
            raise CallRefused("path must be an absolute device path")
        argv = ["pull", remote, remote.rstrip("/").rsplit("/", 1)[-1] or "pulled"]
    elif op == "get_state":
        argv = ["get-state"]
    else:
        argv = ["devices", "-l"]
    shell_line = "adb " + (f"-s {shlex.quote(serial)} " if serial else "") + " ".join(
        shlex.quote(a) for a in argv)
    policy = {"endpoint_id": endpoint["id"], "name": endpoint["name"], "mode": endpoint["mode"],
              "serials": serials, "serial": serial, "commands": approved,
              "allow_install": allow_install, "forward_ports": list(endpoint.get("forward_ports") or []),
              "allow_loopback": bool(endpoint.get("lab_loopback"))}
    if endpoint.get("push_prefixes") is not None:
        policy["push_prefixes"] = list(endpoint["push_prefixes"])
    return {"op": op, "serial": serial, "command_line": shell_line, "approved": approved,
            "policy": policy}


def gate_view(tool_name: str, tool_args: Optional[dict]) -> Tuple[str, dict]:
    """What the interception gate sees for an ``adb`` call.

    Device commands are gated as ``adb_shell`` with ``{"command": ...}`` so
    operator deny/confirm rules on commands apply to them; installs as
    ``adb_install``; anything else as ``adb``. The command recorded for the
    gate is exactly the one the broker will accept.
    """
    args = tool_args if isinstance(tool_args, dict) else {}
    op = str(args.get("op") or "").strip().lower()
    view: Dict[str, Any] = {"endpoint": str(args.get("endpoint") or ""),
                            "serial": str(args.get("serial") or ""), "op": op}
    name = "adb"
    if op in ("shell", "exec_out"):
        name = "adb_shell"
        view["command"] = str(args.get("command") or "").strip()
    elif op == "logcat":
        name = "adb_shell"
        try:
            view["command"] = logcat_command(str(args.get("command") or ""))
        except (CallRefused, ValueError):
            view["command"] = "logcat " + str(args.get("command") or "")
    elif op == "install":
        name = "adb_install"
        view["path"] = str(args.get("path") or "")
    else:
        view.update({k: str(args[k]) for k in ("path", "remote") if args.get(k)})
    if args.get("_confirm_token"):
        view["_confirm_token"] = args["_confirm_token"]
    return name, view


def resolve_policy_endpoint(endpoint: Dict[str, Any], resolver=None) -> str:
    """ip:port for the job, re-validated now (DNS may have changed)."""
    checked = validate_endpoint(name=endpoint["name"], host=endpoint["host"], port=endpoint["port"],
                                mode=endpoint["mode"], serials=endpoint.get("serials") or [],
                                lab_loopback=bool(endpoint.get("lab_loopback")),
                                reason=endpoint.get("reason") or "lab", resolver=resolver)
    address = checked["resolved"][0]
    return f"[{address}]:{checked['port']}" if ":" in address else f"{address}:{checked['port']}"


def record_decisions(session_id: Optional[str], result: Dict[str, Any], endpoint: Dict[str, Any],
                     organization_id: Optional[int] = None) -> List[Dict[str, Any]]:
    """Feed the broker's allow_adb / deny_adb decisions to the egress ledger."""
    from app.services.agent import egress_ledger

    adb = result.get("adb") if isinstance(result.get("adb"), dict) else {}
    decisions = [d for d in adb.get("decisions") or [] if isinstance(d, dict)][:200]
    for item in decisions:
        egress_ledger.record_adb(session_id, endpoint=f"{endpoint['name']} ({endpoint['host']}:{endpoint['port']})",
                                 decision=str(item.get("decision") or ""), kind=str(item.get("kind") or ""),
                                 request=str(item.get("request") or ""), reason=str(item.get("reason") or ""),
                                 serial=str(item.get("serial") or ""), source="adb_broker",
                                 organization_id=organization_id)
    return decisions


async def run(args: Dict[str, Any], *, organization_id: Optional[int], session_id: Optional[str],
              timeout_sec: float = 60) -> Dict[str, Any]:
    """Execute one gated ``adb`` call (the executor has already run the gate)."""
    import asyncio

    from app.services.agent import egress_ledger
    from app.services.agent.custom_probe import (MAX_SHELL_TIMEOUT_SEC, current_sandbox_workspace,
                                                 _post_to_relay)

    if not enabled():
        return {"success": False, "error": "adb_disabled",
                "output": "ADB access is off (AGENT_ADB_ACCESS, isolated sandbox)."}
    ref = args.get("endpoint")
    endpoint = await asyncio.to_thread(find_for_org, organization_id, ref)
    if endpoint is None:
        return {"success": False, "error": "adb_endpoint_unknown",
                "output": "No enabled ADB endpoint of this organization matches "
                          f"'{ref}'. An admin registers endpoints in Settings > Sandbox."}
    label = f"{endpoint['name']} ({endpoint['host']}:{endpoint['port']})"
    try:
        planned = plan(args, endpoint)
        address = await asyncio.to_thread(resolve_policy_endpoint, endpoint)
    except (CallRefused, EndpointRefused) as exc:
        egress_ledger.record_adb(session_id, endpoint=label, decision="deny_adb", kind="call",
                                 request=str(args.get("op") or ""), reason=str(exc),
                                 serial=str(args.get("serial") or ""), source="adb_tool",
                                 organization_id=organization_id)
        return {"success": False, "error": "adb_refused", "output": str(exc)}
    policy = dict(planned["policy"], endpoint=address)
    job: Dict[str, Any] = {"command": planned["command_line"], "adb": policy}
    workspace = current_sandbox_workspace.get()
    if workspace:
        job["workspace"] = workspace
    elif planned["op"] in ("install", "push"):
        return {"success": False, "error": "adb_no_workspace",
                "output": "install / push read a file from the sandbox task workspace; "
                          "this run has none."}
    timeout = max(5.0, min(float(args.get("timeout") or timeout_sec), MAX_SHELL_TIMEOUT_SEC))
    # A placeholder scope host: the job reaches nothing but the ADB endpoint
    # (a private address no scope check would admit) through the broker.
    result = await _post_to_relay(job, ["adb-endpoint.invalid"], timeout)
    decisions = record_decisions(session_id, result, endpoint, organization_id)
    denied = [d for d in decisions if d.get("decision") == "deny_adb"]
    output = str(result.get("stdout") or "")
    if result.get("stderr"):
        output += ("\n" if output else "") + str(result["stderr"])
    return {"success": bool(result.get("ok")) and not denied and result.get("exit_code") in (0, None),
            "output": output[:20000] or str(result.get("error") or ""),
            "endpoint": endpoint["name"], "serial": planned["serial"], "op": planned["op"],
            "adb_decisions": decisions[-20:],
            **({"error": "adb_denied", "denied": [d.get("reason") for d in denied][:5]} if denied else {}),
            **({"egress_note": result["egress_note"]} if result.get("egress_note") else {})}


__all__ = ["ADB_TOOLS", "CallRefused", "EndpointRefused", "enabled", "gate_view", "plan", "run",
           "tool_docs", "validate_endpoint", "record_decisions", "find_for_org", "to_dict",
           "list_endpoints", "create_endpoint", "update_endpoint", "get_endpoint"]
