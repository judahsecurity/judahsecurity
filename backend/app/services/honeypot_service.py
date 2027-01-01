"""Whether an asset looks like a honeypot, judged from data already collected.

Nothing is sent to the target and nothing is stored: the verdict is worked out
from the asset's current ports and technologies each time it is needed, so it
follows the latest scan whichever importer wrote it.

Rules:

* An exposed ``.git``, ``.env`` or backup is never a sign. Those are usually
  real findings, and flagging them would hide what we are looking for.
* A sign that ordinary hosts can show (an old SSH version, an odd mix of
  services) never flags a host alone.
* A port number is not a service. Only services a scanner identified by product
  or banner count, because some firewalls answer on every port.
* Signal titles are our own words. ``evidence`` may quote the target, so it is
  for people and is never put in a model's prompt.
"""

from __future__ import annotations

import logging
import re
import time
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)

POSSIBLE = 0.6
LIKELY = 0.8

_NAMES = ("cowrie", "kippo", "dionaea", "conpot", "glastopf", "opencanary", "honeytrap", "honeyd",
          "kfsensor", "elastichoney", "elasticpot", "heralding", "mailoney", "t-pot")
_NAME_RE = re.compile(r"\b(?:honeypot|" + "|".join(map(re.escape, _NAMES)) + r")\b", re.I)

# Values these honeypots ship with and operators often leave unchanged.
_DEVICE_DEFAULT_RE = re.compile(r"\b(?:Technodrome|Mouser Factory|88111222)\b|Nepenthes Development Team")
_SSH_DEFAULT_RE = re.compile(r"\b(?:6\.0p1 Debian[- ]4\+deb7u2|5\.1p1 Debian[- ]5)\b", re.I)
_FTP_DEFAULT_RE = re.compile(r"220 Welcome to the ftp service", re.I)

_WINDOWS_RE = re.compile(r"Microsoft (?:IIS|Windows|Terminal Services|HTTPAPI|Exchange)|Microsoft-IIS", re.I)
_LINUX_RE = re.compile(r"\b(?:Debian|Ubuntu|Raspbian|CentOS)\b", re.I)

# Scanner service name -> the kind of service it is.
_KINDS = {
    "ftp": "ftp", "ssh": "ssh", "telnet": "telnet", "smtp": "smtp", "tftp": "tftp", "snmp": "snmp",
    "microsoft-ds": "smb", "netbios-ssn": "smb", "smb": "smb", "ms-sql-s": "mssql", "mssql": "mssql",
    "mysql": "mysql", "postgresql": "postgresql", "redis": "redis", "mongodb": "mongodb",
    "mongod": "mongodb", "elasticsearch": "elasticsearch", "memcached": "memcached", "memcache": "memcached",
    "sip": "sip", "mqtt": "mqtt", "pptp": "pptp", "vnc": "vnc", "ms-wbt-server": "rdp", "rdp": "rdp",
    "adb": "adb", "socks5": "socks", "iso-tsap": "s7", "s7comm": "s7", "s7": "s7", "modbus": "modbus",
    "mbap": "modbus", "bacnet": "bacnet", "enip": "enip", "ethernetip": "enip", "dnp3": "dnp3",
    "dnp": "dnp3", "iec-104": "iec104", "guardian-ast": "tank-gauge", "atg": "tank-gauge",
}
_INDUSTRIAL = {"s7", "modbus", "bacnet", "enip", "dnp3", "iec104", "tank-gauge"}
_OFFICE = {"ftp", "telnet", "smb", "mssql", "mysql", "redis", "mongodb", "sip", "rdp", "adb"}
_MANY_KINDS = 8

# Products that each sit alone at a network's edge.
_EDGE_PRODUCTS = {
    "Citrix Gateway": ("citrix", "netscaler"),
    "GlobalProtect": ("globalprotect", "pan-os"),
    "FortiGate": ("fortigate", "fortinet", "fortios"),
    "Ivanti Connect Secure": ("pulse secure", "ivanti connect secure"),
    "F5 BIG-IP": ("big-ip", "bigip"),
    "SonicWall": ("sonicwall",),
    "Cisco ASA": ("cisco asa", "cisco-asa", "cisco adaptive security"),
    "Zyxel": ("zyxel",),
    "Sophos Firewall": ("sophos",),
    "Check Point": ("check point", "checkpoint"),
    "VMware vCenter": ("vcenter",),
    "Outlook Web App": ("outlook web app", "outlook web access"),
}


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _enum(value: Any) -> str:
    return str(getattr(value, "value", value) or "").lower()


def assess(ports: Iterable[Any], technologies: Iterable[str] = ()) -> Optional[Dict[str, Any]]:
    """``{level, score, signals}`` for a host that looks like a honeypot, else ``None``.

    ``ports`` are ``PortService`` rows, ``technologies`` are technology names.
    """
    signals: List[Dict[str, Any]] = []

    def add(sid: str, title: str, weight: float, evidence: str) -> None:
        if not any(s["id"] == sid for s in signals):
            signals.append({"id": sid, "title": title, "weight": weight, "evidence": evidence[:160]})

    kinds: Dict[str, int] = {}
    windows = linux = ""
    for port in ports:
        if _enum(getattr(port, "state", "open")) != "open":
            continue
        number = getattr(port, "port", None)
        product = _text(getattr(port, "service_product", None))
        version = _text(getattr(port, "service_version", None))
        extra = _text(getattr(port, "service_extra_info", None))
        banner = _text(getattr(port, "banner", None))
        cert = " ".join(_text(getattr(port, f, None)) for f in ("ssl_cert_subject", "ssl_cert_issuer"))
        metadata = getattr(port, "metadata_", None)
        scripts = metadata.get("scanner_scripts") if isinstance(metadata, dict) else None
        script_text = " ".join(map(str, scripts.values())) if isinstance(scripts, dict) else ""

        # Not the banner: a web page may mention honeypots, and anti-spam form
        # fields are called that.
        named = _NAME_RE.search(f"{product} {version} {extra} {cert}")
        if named:
            add("honeypot_product", "a scanner identified honeypot software", 0.8,
                f"port {number}: {named.group(0)}")
        everything = f"{product} {version} {extra} {cert} {banner} {script_text}"
        default = _DEVICE_DEFAULT_RE.search(everything)
        if default:
            add("honeypot_default", "a service shows a honeypot's built-in identity", 0.7,
                f"port {number}: {default.group(0)}")
        default = _SSH_DEFAULT_RE.search(f"{version} {banner}") or _FTP_DEFAULT_RE.search(banner)
        if default:
            add("default_banner", "a service banner is the default of a common honeypot", 0.3,
                f"port {number}: {default.group(0)}")

        if not (product or banner):
            continue
        kind = _KINDS.get(_text(getattr(port, "service_name", None)).lower())
        if kind:
            kinds.setdefault(kind, number)
        identity = f"{product} {version} {extra} {banner[:300]}"
        if not windows and (m := _WINDOWS_RE.search(identity)):
            windows = f"port {number} {m.group(0)}"
        elif not linux and (m := _LINUX_RE.search(identity)):
            linux = f"port {number} {m.group(0)}"

    listed = ", ".join(f"{k} ({p})" for k, p in sorted(kinds.items()))
    if len(kinds) >= _MANY_KINDS:
        add("many_services", "one host runs an implausible number of unrelated services", 0.35, listed)
    if _INDUSTRIAL & set(kinds) and len(_OFFICE & set(kinds)) >= 2:
        add("industrial_mix", "industrial control protocols run beside ordinary server software", 0.35, listed)
    if windows and linux:
        # A NAT or load balancer in front of two machines does this too.
        add("os_conflict", "services claim to run on both Windows and Linux", 0.25, f"{windows}; {linux}")

    names = [t.strip().lower() for t in technologies if isinstance(t, str)]
    # Whole names only: "Honeypot for Contact Form 7" is an anti-spam plugin.
    if exact := next((n for n in names if n in _NAMES), None):
        add("honeypot_product", "a scanner identified honeypot software", 0.8, f"technology: {exact}")
    edge = sorted(label for label, words in _EDGE_PRODUCTS.items()
                  if any(w in n for n in names for w in words))
    if len(edge) >= 3:
        add("product_mix", "one host claims to be several rival gateway products at once",
            0.8 if len(edge) >= 5 else 0.5, ", ".join(edge))

    score = round(min(1.0, sum(s["weight"] for s in signals)), 2)
    if score < POSSIBLE:
        return None
    return {"level": "likely" if score >= LIKELY else "possible", "score": score, "signals": signals}


def assess_asset(asset: Any) -> Optional[Dict[str, Any]]:
    """``assess`` for an ``Asset`` with its ports and technologies. Never raises:
    a page or tool must not fail over a hint."""
    try:
        return assess(asset.port_services, [t.name for t in asset.technologies])
    except Exception:
        logger.warning("honeypot assessment failed", exc_info=True)
        return None


def reasons(verdict: Dict[str, Any]) -> str:
    """The signals in our own words, safe to show a model."""
    return "; ".join(s["title"] for s in verdict["signals"])


# ---------------------------------------------------------------------------
# Lookup by host, for the agents
# ---------------------------------------------------------------------------

_TTL_SECONDS = 120.0
_CACHE_MAX = 2048
_cache: Dict[Tuple[int, str], Tuple[float, Optional[Dict[str, Any]]]] = {}


def flagged_hosts(db: Any, organization_id: int, hosts: Iterable[str]) -> Dict[str, Dict[str, Any]]:
    """Verdicts for those of ``hosts`` that look like honeypots, by host.

    A name is also judged by the IP assets it resolves to, which is where port
    scans by address keep their results.
    """
    from sqlalchemy import func
    from sqlalchemy.orm import selectinload

    from app.models.asset import Asset

    wanted: Set[str] = {h.strip().lower() for h in hosts if h and h.strip()}
    if not wanted or not organization_id:
        return {}

    def load(values: Set[str]) -> List[Any]:
        return (db.query(Asset)
                .filter(Asset.organization_id == organization_id, func.lower(Asset.value).in_(values))
                .options(selectinload(Asset.port_services), selectinload(Asset.technologies)).all())

    addresses: Dict[str, Set[str]] = {h: {h} for h in wanted}
    assets = load(wanted)
    for asset in assets:
        ips = {str(ip).lower() for ip in [asset.ip_address, *(asset.ip_addresses or [])] if ip}
        addresses[asset.value.lower()] |= ips
    more = set().union(*addresses.values()) - wanted
    if more:
        assets += load(more)
    verdicts: Dict[str, Dict[str, Any]] = {}
    for asset in assets:
        verdict = assess_asset(asset)
        key = asset.value.lower()
        if verdict and verdict["score"] > verdicts.get(key, {"score": 0})["score"]:
            verdicts[key] = verdict
    out = {}
    for host, values in addresses.items():
        found = [verdicts[v] for v in values if v in verdicts]
        if found:
            out[host] = max(found, key=lambda v: v["score"])
    return out


def lookup(organization_id: Optional[int], hosts: Iterable[str]) -> Dict[str, Dict[str, Any]]:
    """``flagged_hosts`` with its own session and a short cache. Never raises.
    A failed lookup is not cached, so it is not taken for a clean host."""
    if not organization_id:
        return {}
    now = time.monotonic()
    wanted = {h.strip().lower() for h in hosts if h and h.strip()}
    known = {h: hit[1] for h in wanted
             if (hit := _cache.get((organization_id, h))) and hit[0] > now}
    missing = wanted - set(known)
    if missing:
        try:
            from app.db.database import SessionLocal

            db = SessionLocal()
            try:
                found = flagged_hosts(db, organization_id, missing)
            finally:
                db.close()
        except Exception:
            logger.warning("honeypot lookup failed", exc_info=True)
        else:
            if len(_cache) + len(missing) > _CACHE_MAX:
                _cache.clear()
            for host in missing:
                known[host] = found.get(host)
                _cache[(organization_id, host)] = (now + _TTL_SECONDS, known[host])
    return {h: v for h, v in known.items() if v}


def briefing(organization_id: Optional[int], hosts: Iterable[str]) -> str:
    """A note for an agent about to test ``hosts``, or an empty string."""
    flagged = lookup(organization_id, hosts)
    if not flagged:
        return ""
    lines = [f"- {host}: {v['level']} honeypot ({reasons(v)})" for host, v in sorted(flagged.items())]
    return ("Judah's scans suggest these hosts may be honeypots:\n" + "\n".join(lines) +
            "\nCheck that early with few requests. Do not run files or code taken from them, and say in "
            "your conclusion that findings on them may be bait.")
