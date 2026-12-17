"""Read-only mail DNS posture; no SMTP connections or SPF include expansion."""

import asyncio
import re
from datetime import datetime, timezone

import dns.asyncresolver
import dns.exception
import dns.resolver

# Match on a DNS label boundary, not a substring or inferred ownership.
PROVIDERS = {
    "mail.protection.outlook.com": "Microsoft 365",
    "ppe-hosted.com": "Proofpoint",
    "pphosted.com": "Proofpoint",
    "google.com": "Google",
    "googlemail.com": "Google",
    "mimecast.com": "Mimecast",
}
POLICIES = {"none", "quarantine", "reject"}


def mail_provider(host):
    return next((provider for suffix, provider in PROVIDERS.items()
                 if host == suffix or host.endswith("." + suffix)), None)


async def lookup(resolver, name, kind):
    try:
        return "ok", list(await resolver.resolve(name, kind, search=False, lifetime=2.0))
    except dns.resolver.NXDOMAIN:
        return "nxdomain", []
    except dns.resolver.NoAnswer:
        return "no_data", []
    except dns.exception.DNSException:
        return "unknown", []


def txt_strings(records):
    return [b"".join(record.strings).decode("utf-8", errors="replace") for record in records]


def spf_status(state, records):
    values = [value for value in records if re.match(r"^v=spf1(?:\s|$)", value, re.I)]
    if state == "unknown":
        return {"status": "unknown"}
    if not values:
        return {"status": "missing"}
    if len(values) > 1:
        return {"status": "multiple", "records": values}
    tokens = values[0].lower().split()[1:]
    all_terms = [t for t in tokens if re.fullmatch(r"[+?~-]?all", t)]
    qualifier = (all_terms[0][0] if len(all_terms[0]) > 3 else "+") if all_terms else None
    return {
        "status": {"+": "pass_all", "?": "neutral", "~": "softfail", "-": "fail"}.get(
            qualifier, "redirect" if any(t.startswith("redirect=") for t in tokens) else "no_all"
        ),
        "records": values,
        "includes": [t.split(":", 1)[1] for token in tokens
                     if (t := token.lstrip("+?~-")).startswith("include:")],
    }


def parse_dmarc(records):
    candidates = [v for v in records if re.match(r"^\s*v\s*=\s*DMARC1\s*(?:;|$)", v, re.I)]
    if not candidates:
        return "missing", None, None
    if len(candidates) > 1:
        return "multiple", None, None
    raw = candidates[0]
    tags = {}
    for part in raw.split(";"):
        key, sep, value = part.strip().partition("=")
        if not part.strip():
            continue
        key, value = key.strip().lower(), value.strip().lower()
        if not sep or key in tags:
            return "invalid", None, raw
        tags[key] = value
    if any(tags[tag] not in POLICIES for tag in ("p", "sp", "np") if tag in tags):
        return "invalid", None, raw
    if "p" not in tags:
        # RFC 9989 only treats it as monitoring if reporting is properly configured.
        # Do not claim enforcement or a missing record without evaluating that URI.
        return "policy_unspecified", None, raw
    return "published", tags, raw


async def dmarc_status(resolver, name, domain_state):
    labels = name.split(".")
    parents = labels[1:] if len(labels) <= 8 else labels[-7:]
    direct_issue = None
    selected = None
    for index, source in enumerate([name] + [".".join(parents[i:]) for i in range(len(parents))]):
        result, records = await lookup(resolver, "_dmarc." + source, "TXT")
        if result == "unknown":
            return {"status": "unknown", "source": source, "direct_issue": direct_issue}
        status, tags, raw = parse_dmarc(txt_strings(records))
        if index == 0 and status != "missing" and not tags:
            direct_issue = status
            # A present but ambiguous policy should not be described as absent.
            if status in {"invalid", "policy_unspecified"}:
                return {"status": status, "source": source, "record": raw}
        if tags:
            if index == 0:
                return {"status": tags["p"], "source": source, "record": raw}
            if tags.get("psd") == "y":
                if selected is None or not selected[0].endswith("." + source) or selected[0].count(".") != source.count(".") + 1:
                    selected = (source, tags, raw)
                break
            selected = (source, tags, raw)
            if tags.get("psd") == "n":
                break
    if selected:
        source, tags, raw = selected
        if domain_state == "unknown" and "np" in tags and tags["np"] != tags.get("sp", tags["p"]):
            return {"status": "unknown", "source": source, "direct_issue": direct_issue}
        policy = tags.get("np" if domain_state == "nxdomain" else "sp", tags["p"])
        return {"status": policy, "source": source, "record": raw,
                "inherited": True, "direct_issue": direct_issue}
    return {"status": direct_issue or "missing"}


async def mx_details(resolver, records):
    entries = sorted({(record.preference, str(record.exchange).lower().rstrip("."))
                      for record in records})
    if entries == [(0, "")]:
        return "null", []
    targets = list(dict.fromkeys(host for _, host in entries if host))[:8]

    async def check(host):
        a, aaaa = await asyncio.gather(lookup(resolver, host, "A"), lookup(resolver, host, "AAAA"))
        return host, "resolves" if a[1] or aaaa[1] else (
            "unknown" if "unknown" in (a[0], aaaa[0]) else "no_address"
        )

    checks = dict(await asyncio.gather(*(check(host) for host in targets)))
    return ("invalid_null_mix" if any(not host for _, host in entries) else "published"), [
        {"priority": priority, "host": host or ".", "provider": mail_provider(host),
         "resolution": checks.get(host, "not_checked")}
        for priority, host in entries[:64]
    ]


async def inspect_email_dns(name, resolver=None):
    """Inspect only DNS, with a bounded parent walk and address checks per domain."""
    name = name.rstrip(".").lower()
    now = datetime.now(timezone.utc).isoformat()
    labels = name.split(".")
    if len(labels) < 2 or len(name) > 245 or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels
    ):
        return {"checked_at": now, "mx_status": "invalid_domain", "mx": [],
                "spf": {"status": "unknown"}, "dmarc": {"status": "unknown"}}

    async def run():
        (mx_state, mx), (txt_state, txt) = await asyncio.gather(
            lookup(resolver, name, "MX"), lookup(resolver, name, "TXT")
        )
        mx_result, dmarc = await asyncio.gather(mx_details(resolver, mx), dmarc_status(resolver, name, txt_state if mx_state == "unknown" else mx_state))
        return {"checked_at": now, "mx_status": mx_result[0] if mx else mx_state, "mx": mx_result[1],
                "mx_truncated": len(mx) > 64, "spf": spf_status(txt_state, txt_strings(txt)), "dmarc": dmarc}

    try:
        resolver = resolver or dns.asyncresolver.Resolver()
        return await asyncio.wait_for(run(), timeout=12)
    except (TimeoutError, OSError, dns.exception.DNSException):
        return {"checked_at": now, "mx_status": "unknown", "mx": [],
                "spf": {"status": "unknown"}, "dmarc": {"status": "unknown"}}
