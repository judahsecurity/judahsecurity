"""Manifest-review facts beyond the component surface (E60/E61, q3).

Pure functions over data :func:`surface.extract_surface` already holds:

* **Signing** (:func:`signing_facts`): which schemes sign the package (v1 JAR
  signature files, v2 / v3 / v3.1 blocks of the APK Signing Block), the
  signer certificate subject and SHA-256 per scheme, and whether it is the
  SDK's auto-generated debug certificate. A v1-only package installable below
  Android 7 (minSdk < 24) is flagged: v1 does not cover the whole file.
* **Frameworks** (:func:`frameworks`): Flutter, React Native (Hermes),
  Xamarin / .NET, Cordova, Capacitor, Unity, NativeScript, by bundled files.
  Where the app logic is not in DEX, DEX-level findings are only part of it.
* **Meta-data** (:func:`meta_data`): application and component
  ``<meta-data>``; values that look like credentials (platform detectors or a
  key-like name) are only reported as fingerprints.
* **Backup rules** (:func:`backup_rules`): ``fullBackupContent`` and
  ``dataExtractionRules`` files, their include / exclude rules, and whether
  the effective configuration backs up everything.
* **Task hijacking review** (:func:`task_risks`): ``taskAffinity``,
  ``launchMode`` and ``allowTaskReparenting`` combinations worth a look.
* **FileProvider paths** (:func:`file_provider_paths`): the ``<paths>`` file
  of every provider that has one, with broad entries (``root-path``, or a
  path of ``""``, ``.`` or ``/``) marked.

Every list is capped and every value clipped. Idea from ARTEX
(android/staticfacts.go, signing.go, split.go); independent implementation.
"""

from __future__ import annotations

import hashlib
import re
import struct
from typing import Any, Callable, Dict, List, Optional, Tuple

MAX_META = 100
MAX_RULES = 100
MAX_PATHS = 60
MAX_PROVIDER_FILES = 20
MAX_TASK_ROWS = 60
MAX_CERTS = 4
MAX_V1_SIG_BYTES = 256 * 1024
MAX_FACT_LEN = 300

SIG_BLOCK_MAGIC = b"APK Sig Block 42"
SCHEME_IDS = {0x7109871A: "v2", 0xF05368C0: "v3", 0x1B93AD61: "v3.1"}
DEBUG_CN = "android debug"

LAUNCH_MODES = {0: "standard", 1: "singleTop", 2: "singleTask", 3: "singleInstance",
                4: "singleInstancePerTask"}
PROVIDER_PATH_TAGS = ("root-path", "files-path", "cache-path", "external-path",
                      "external-files-path", "external-cache-path", "external-media-path")
FILE_PROVIDER_META = ("android.support.FILE_PROVIDER_PATHS",)
_KEYLIKE = re.compile(r"(?i)(?:api[_.-]?key|secret|token|password|passwd|client[_.-]?id|"
                      r"private|credential|auth)")

# (framework, kind, pattern) - kind "exact", "prefix" or "lib" (lib/<abi>/<name>)
FRAMEWORK_MARKERS: Tuple[Tuple[str, str, str], ...] = (
    ("flutter", "lib", "libflutter.so"),
    ("flutter", "prefix", "assets/flutter_assets/"),
    ("flutter", "lib", "libapp.so"),
    ("react_native", "lib", "libreactnativejni.so"),
    ("react_native", "exact", "assets/index.android.bundle"),
    ("react_native", "lib", "libhermes.so"),
    ("xamarin", "lib", "libmonodroid.so"),
    ("xamarin", "lib", "libxamarin-app.so"),
    ("xamarin", "lib", "libmonosgen-2.0.so"),
    ("xamarin", "prefix", "assemblies/"),
    ("cordova", "exact", "assets/www/cordova.js"),
    ("cordova", "exact", "assets/www/cordova_plugins.js"),
    ("capacitor", "exact", "assets/capacitor.config.json"),
    ("capacitor", "exact", "assets/public/native-bridge.js"),
    ("unity", "lib", "libunity.so"),
    ("unity", "lib", "libil2cpp.so"),
    ("unity", "prefix", "assets/bin/Data/"),
    ("nativescript", "lib", "libNativeScript.so"),
)
FRAMEWORK_NOTES = {
    "flutter": "app logic is compiled Dart in libapp.so; DEX anchors cover the platform shell only",
    "react_native": "app logic is the JavaScript (or Hermes bytecode) bundle under assets/",
    "xamarin": "app logic is .NET assemblies; DEX holds generated bindings",
    "cordova": "app logic is web content under assets/www; review its plugins and WebView config",
    "capacitor": "app logic is web content under assets/public; review the native bridge plugins",
    "unity": "game logic is IL2CPP native code or Mono assemblies",
    "nativescript": "app logic is JavaScript under assets/app",
}


def _clip(value: Any, limit: int = MAX_FACT_LEN) -> str:
    text = "" if value is None else str(value)
    return text if len(text) <= limit else text[:limit] + "..."


# ------------------------------------------------------------------ DER / X.509


def _der(data: bytes, pos: int, end: Optional[int] = None) -> Tuple[int, int, int]:
    """(tag, content start, content end) of the TLV at ``pos``."""
    end = len(data) if end is None else end
    if pos + 2 > end:
        raise ValueError("truncated DER")
    tag = data[pos]
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4 or pos + n > end:
            raise ValueError("bad DER length")
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    if pos + length > end:
        raise ValueError("DER value out of bounds")
    return tag, pos, pos + length


def _children(data: bytes, start: int, end: int, limit: int = 64) -> List[Tuple[int, int, int]]:
    out = []
    pos = start
    while pos < end and len(out) < limit:
        tag, cstart, cend = _der(data, pos, end)
        out.append((tag, cstart, cend))
        pos = cend
    return out


_NAME_OIDS = {b"\x55\x04\x03": "CN", b"\x55\x04\x0a": "O", b"\x55\x04\x0b": "OU",
              b"\x55\x04\x06": "C", b"\x55\x04\x07": "L", b"\x55\x04\x08": "ST"}


def _name(data: bytes, start: int, end: int) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for _t, s, e in _children(data, start, end):  # SET
        for _t2, s2, e2 in _children(data, s, e):  # SEQUENCE {oid, value}
            parts = _children(data, s2, e2, 2)
            if len(parts) != 2 or parts[0][0] != 0x06:
                continue
            key = _NAME_OIDS.get(data[parts[0][1]:parts[0][2]])
            if not key:
                continue
            tag, vs, ve = parts[1]
            raw = data[vs:ve]
            text = raw.decode("utf-16-be", "replace") if tag == 0x1E else raw.decode("utf-8", "replace")
            out.setdefault(key, text[:200])
    return out


def certificate_info(cert: bytes) -> Dict[str, Any]:
    """Subject, issuer and SHA-256 of a DER X.509 certificate (no validation)."""
    info: Dict[str, Any] = {"sha256": hashlib.sha256(cert).hexdigest()}
    try:
        _t, s, e = _der(cert, 0)
        tbs_tag, ts, te = _der(cert, s, e)
        fields = _children(cert, ts, te, 8)
        if fields and fields[0][0] == 0xA0:  # explicit version
            fields = fields[1:]
        # serial, signature algorithm, issuer, validity, subject
        if len(fields) >= 5:
            issuer = _name(cert, fields[2][1], fields[2][2])
            subject = _name(cert, fields[4][1], fields[4][2])
            info["subject"] = ", ".join(f"{k}={v}" for k, v in subject.items())[:300]
            info["issuer"] = ", ".join(f"{k}={v}" for k, v in issuer.items())[:300]
            info["debug"] = subject.get("CN", "").strip().lower() == DEBUG_CN
    except ValueError:
        info["error"] = "unparsable certificate"
    return info


def pkcs7_certificates(blob: bytes) -> List[bytes]:
    """DER certificates of a PKCS#7 SignedData (a v1 ``META-INF/*.RSA`` file)."""
    try:
        _t, s, e = _der(blob, 0)  # ContentInfo
        parts = _children(blob, s, e, 2)
        if len(parts) != 2 or parts[1][0] != 0xA0:
            return []
        _t, ss, se = _der(blob, parts[1][1], parts[1][2])  # SignedData SEQUENCE
        for tag, cs, ce in _children(blob, ss, se, 8):
            if tag == 0xA0:  # [0] IMPLICIT certificates
                certs = []
                pos = cs
                while pos < ce and len(certs) < MAX_CERTS:
                    _ct, _vs, vend = _der(blob, pos, ce)
                    certs.append(blob[pos:vend])
                    pos = vend
                return certs
    except ValueError:
        return []
    return []


# ------------------------------------------------------------------ signing


def _lp(data: bytes, pos: int, end: int) -> Tuple[int, int]:
    """Length-prefixed (u32) value: (start, end)."""
    if pos + 4 > end:
        raise ValueError("truncated length prefix")
    (n,) = struct.unpack_from("<I", data, pos)
    if pos + 4 + n > end:
        raise ValueError("length prefix out of bounds")
    return pos + 4, pos + 4 + n


def signing_block(apk: bytes) -> Dict[int, Tuple[int, int]]:
    """id -> (start, end) of each pair in the APK Signing Block, or {}."""
    eocd = apk.rfind(b"PK\x05\x06", max(0, len(apk) - 65557))
    if eocd < 0 or eocd + 22 > len(apk):
        return {}
    (cd_off,) = struct.unpack_from("<I", apk, eocd + 16)
    if cd_off < 32 or cd_off > len(apk) or apk[cd_off - 16:cd_off] != SIG_BLOCK_MAGIC:
        return {}
    (size,) = struct.unpack_from("<Q", apk, cd_off - 24)
    start = cd_off - size - 8
    if start < 0 or size < 24:
        return {}
    (size2,) = struct.unpack_from("<Q", apk, start)
    if size2 != size:
        return {}
    pairs: Dict[int, Tuple[int, int]] = {}
    pos, end = start + 8, cd_off - 24
    while pos + 12 <= end and len(pairs) < 64:
        (n,) = struct.unpack_from("<Q", apk, pos)
        if n < 4 or pos + 8 + n > end:
            break
        (pid,) = struct.unpack_from("<I", apk, pos + 8)
        pairs.setdefault(pid, (pos + 12, pos + 8 + n))
        pos += 8 + n
    return pairs


def _block_certificates(apk: bytes, start: int, end: int) -> List[bytes]:
    """First certificates of each signer in a v2 / v3 scheme block."""
    certs: List[bytes] = []
    s_start, s_end = _lp(apk, start, end)  # signers sequence
    pos = s_start
    while pos < s_end and len(certs) < MAX_CERTS:
        signer_start, signer_end = _lp(apk, pos, s_end)
        pos = signer_end
        sd_start, sd_end = _lp(apk, signer_start, signer_end)  # signed data
        _dg_start, dg_end = _lp(apk, sd_start, sd_end)  # digests
        c_start, c_end = _lp(apk, dg_end, sd_end)  # certificates
        cpos = c_start
        while cpos < c_end and len(certs) < MAX_CERTS:
            cert_start, cert_end = _lp(apk, cpos, c_end)
            certs.append(apk[cert_start:cert_end])
            cpos = cert_end
    return certs


def signing_facts(apk: bytes, members: Dict[str, Any], read: Callable[[str, int], Optional[bytes]],
                  min_sdk: Optional[int]) -> Dict[str, Any]:
    """Signature schemes, signer certificates and debug-certificate detection."""
    schemes: List[str] = []
    certs: List[Dict[str, Any]] = []
    errors: List[str] = []
    v1_files = [m for m in members if m.startswith("META-INF/") and m.count("/") == 1
                and m.upper().endswith((".RSA", ".DSA", ".EC"))]
    has_sf = any(m.startswith("META-INF/") and m.upper().endswith(".SF") for m in members)
    if v1_files and has_sf:
        schemes.append("v1")
        for member in v1_files[:2]:
            blob = read(member, MAX_V1_SIG_BYTES)
            if not blob:
                continue
            for cert in pkcs7_certificates(blob):
                certs.append({"scheme": "v1", "file": member, **certificate_info(cert)})
    try:
        pairs = signing_block(apk)
    except struct.error:
        pairs = {}
    for pid, label in SCHEME_IDS.items():
        if pid not in pairs:
            continue
        schemes.append(label)
        start, end = pairs[pid]
        try:
            for cert in _block_certificates(apk, start, end):
                certs.append({"scheme": label, **certificate_info(cert)})
        except (ValueError, struct.error) as exc:
            errors.append(f"{label} block: {exc}"[:200])
    seen = set()
    unique = []
    for cert in certs:
        key = (cert["scheme"], cert["sha256"])
        if key not in seen and len(unique) < MAX_CERTS * 3:
            seen.add(key)
            unique.append(cert)
    debug = any(c.get("debug") for c in unique)
    risks = []
    if debug:
        risks.append("debug_certificate")
    if schemes == ["v1"] and (min_sdk is None or min_sdk < 24):
        risks.append("v1_only_signature")
    if not schemes:
        risks.append("unsigned")
    return {"schemes": schemes, "certificates": unique, "debug_certificate": debug,
            "risks": risks, "errors": errors}


# --------------------------------------------------------------- frameworks


def frameworks(members: List[str]) -> List[Dict[str, Any]]:
    libs = {m.rsplit("/", 1)[-1] for m in members if m.startswith("lib/") and m.count("/") == 2}
    names = set(members)
    found: Dict[str, List[str]] = {}
    for fw, kind, pattern in FRAMEWORK_MARKERS:
        hit = ((kind == "lib" and pattern in libs)
               or (kind == "exact" and pattern in names)
               or (kind == "prefix" and any(m.startswith(pattern) for m in members)))
        if hit:
            found.setdefault(fw, []).append(pattern)
    # libapp.so alone is a common library name; Flutter needs its engine or assets too.
    if found.get("flutter") == ["libapp.so"]:
        found.pop("flutter")
    return [{"name": fw, "markers": markers, "note": FRAMEWORK_NOTES.get(fw, "")}
            for fw, markers in sorted(found.items())]


# ---------------------------------------------------------------- meta-data


def meta_data(app: Any, package: str, secret_kind: Callable[[str], str]) -> List[Dict[str, Any]]:
    """Application and component ``<meta-data>``, credential-looking values withheld."""
    from app.services.secret_safety import secret_descriptor

    if app is None:
        return []
    out: List[Dict[str, Any]] = []
    holders = [("application", app)] + [(c.get("name") or c.tag, c) for c in app.children
                                         if c.tag in ("activity", "activity-alias", "service",
                                                      "receiver", "provider")]
    for owner, el in holders:
        for md in el.find_all("meta-data"):
            if len(out) >= MAX_META:
                return out
            name = _clip(md.get("name"), 200)
            if not name:
                continue
            row: Dict[str, Any] = {"owner": _clip(owner, 200), "name": name}
            resource = md.get("resource")
            if resource not in (None, ""):
                row["resource"] = _clip(resource, 64)
            value = md.get("value")
            if value not in (None, ""):
                text = str(value)
                kind = secret_kind(text) if isinstance(value, str) else ""
                if kind or (isinstance(value, str) and _KEYLIKE.search(name) and len(text) >= 8):
                    desc = secret_descriptor(text)
                    row.update({"redacted": desc["redacted"], "fingerprint": desc["fingerprint"],
                                "secret_kind": kind or "key_like_name"})
                else:
                    row["value"] = _clip(value, 200)
            out.append(row)
    return out


# ------------------------------------------------------------- backup rules


def _rules(root: Any, section: str = "") -> List[Dict[str, Any]]:
    rules = []
    for child in root.children:
        if child.tag not in ("include", "exclude"):
            continue
        rules.append({"section": section, "action": child.tag,
                      "domain": _clip(child.get("domain", android=False), 40),
                      "path": _clip(child.get("path", android=False), 200),
                      "require_flags": _clip(child.get("requireFlags", android=False), 80)})
    return rules


def parse_backup_rules(root: Any, member: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {"file": member, "kind": root.tag, "rules": []}
    if root.tag == "full-backup-content":
        out["rules"] = _rules(root)
    elif root.tag == "data-extraction-rules":
        for section in root.children:
            if section.tag not in ("cloud-backup", "device-transfer"):
                continue
            if section.tag == "cloud-backup":
                flag = section.get("disableIfNoEncryptionCapabilities", android=False)
                out["cloud_backup_requires_encryption"] = str(flag).lower() == "true"
            out["rules"].extend(_rules(section, section.tag))
    if len(out["rules"]) > MAX_RULES:
        out["rules_truncated"] = len(out["rules"]) - MAX_RULES
        out["rules"] = out["rules"][:MAX_RULES]
    return out


def backup_assessment(allow_backup: bool, files: List[Dict[str, Any]],
                      full_backup_content: Any) -> Dict[str, Any]:
    """What the effective backup configuration exposes."""
    risks: List[str] = []
    if allow_backup:
        if full_backup_content is False:
            risks.append("key_value_backup_only")
        elif not files:
            risks.append("backs_up_all_app_data")
        for f in files:
            includes = [r for r in f["rules"] if r["action"] == "include"]
            excludes = [r for r in f["rules"] if r["action"] == "exclude"]
            if not includes and not excludes:
                risks.append(f"{f['file']}: no rules (everything backed up)")
            for r in includes:
                if r["domain"] in ("root", "sharedpref", "database", "file") and \
                        r["path"] in ("", ".", "/"):
                    risks.append(f"{f['file']}: includes the whole {r['domain']} domain"
                                 + (f" ({r['section']})" if r["section"] else ""))
            if f["kind"] == "data-extraction-rules" and not f.get("cloud_backup_requires_encryption"):
                if any(r["section"] == "cloud-backup" for r in f["rules"]):
                    risks.append(f"{f['file']}: cloud backup does not require encryption")
    return {"risks": risks[:20]}


# ------------------------------------------------------------- task hijacking


def task_risks(app: Any, package: str, target_sdk: Optional[int],
               qualify: Callable[[str, str], str]) -> Dict[str, Any]:
    if app is None:
        return {"activities": [], "risks": []}
    app_affinity = app.get("taskAffinity")
    app_reparent = app.get("allowTaskReparenting") is True
    rows: List[Dict[str, Any]] = []
    risks: List[Dict[str, Any]] = []
    for el in app.children:
        if el.tag not in ("activity", "activity-alias") or len(rows) >= MAX_TASK_ROWS:
            continue
        name = qualify(_clip(el.get("name"), 300), package)
        affinity_raw = el.get("taskAffinity")
        affinity = (str(affinity_raw) if affinity_raw is not None
                    else (str(app_affinity) if app_affinity is not None else package))
        mode_raw = el.get("launchMode")
        mode = LAUNCH_MODES.get(mode_raw, str(mode_raw)) if isinstance(mode_raw, int) else (
            str(mode_raw) if mode_raw not in (None, "") else "standard")
        reparent = el.get("allowTaskReparenting")
        reparent = app_reparent if reparent is None else reparent is True
        exported = el.get("exported")
        has_filter = bool(el.find_all("intent-filter"))
        exported_eff = exported is True or (exported is None and has_filter and (
            target_sdk is None or target_sdk < 31))
        if mode == "standard" and affinity == package and not reparent:
            continue
        rows.append({"activity": name, "launch_mode": mode, "task_affinity": _clip(affinity, 200),
                     "allow_task_reparenting": reparent, "exported": exported_eff})
        if reparent:
            risks.append({"activity": name, "risk": "allow_task_reparenting"})
        if affinity not in ("", package) and not affinity.startswith(package + ":"):
            risks.append({"activity": name, "risk": "foreign_task_affinity",
                          "detail": _clip(affinity, 200)})
        if mode in ("singleTask", "singleInstance") and affinity != "" and exported_eff:
            risks.append({"activity": name, "risk": "single_task_with_affinity",
                          "detail": f"launchMode {mode}, affinity {affinity or '(none)'}"})
    if app_affinity not in (None, "", package):
        risks.append({"activity": "(application)", "risk": "foreign_task_affinity",
                      "detail": _clip(app_affinity, 200)})
    return {"activities": rows, "risks": risks[:MAX_TASK_ROWS],
            "note": ("task hijacking needs a malicious app on the device; Android 11+ "
                     "(and targetSdk 28+ for some variants) narrows it. Review on a device.")}


# ------------------------------------------------------------- file provider


def parse_provider_paths(root: Any, member: str) -> Dict[str, Any]:
    paths = []
    for child in root.children:
        if child.tag not in PROVIDER_PATH_TAGS:
            continue
        path = _clip(child.get("path", android=False), 200)
        broad = child.tag == "root-path" or path in ("", ".", "/")
        paths.append({"type": child.tag, "name": _clip(child.get("name", android=False), 80),
                      "path": path, "broad": broad})
    out: Dict[str, Any] = {"file": member, "paths": paths[:MAX_PATHS]}
    if len(paths) > MAX_PATHS:
        out["paths_truncated"] = len(paths) - MAX_PATHS
    return out


def file_provider_refs(app: Any) -> List[Tuple[Any, str]]:
    """(provider element, paths resource reference) for providers with a paths file."""
    out = []
    if app is None:
        return out
    for el in app.find_all("provider"):
        for md in el.find_all("meta-data"):
            if str(md.get("name") or "") in FILE_PROVIDER_META and md.get("resource"):
                out.append((el, str(md.get("resource"))))
    return out[:MAX_PROVIDER_FILES]


__all__ = ["backup_assessment", "certificate_info", "file_provider_refs", "frameworks",
           "meta_data", "parse_backup_rules", "parse_provider_paths", "pkcs7_certificates",
           "signing_block", "signing_facts", "task_risks"]
