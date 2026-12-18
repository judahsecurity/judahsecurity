"""iOS IPA static inventory (b1, P52 fallback). Pure Python; nothing runs.

``analyze(data, name) -> dict`` (schema ``re_ipa.v1``):

* **Bundle**: ``Payload/<Name>.app/`` located in the zip; ``Info.plist``
  (binary or XML, ``plistlib``) -> identifier, name, versions, minimum OS,
  executable, device families, URL schemes (``CFBundleURLTypes``), queried
  schemes, background modes, privacy usage descriptions, App Transport
  Security (global flags and per-domain exceptions, each with a risk note).
* **Provisioning**: the XML plist inside ``embedded.mobileprovision`` (the
  CMS signature is not verified) -> team, entitlements (``get-task-allow``,
  associated domains, keychain groups, push environment), expiry, profile
  kind (development / ad hoc / enterprise / app store).
* **Mach-O headers** (no disassembly): thin and fat (32/64-bit) binaries in
  the bundle -> architectures, file type, PIE, and from the load commands in
  the first window: linked dylibs, rpaths, ``LC_ENCRYPTION_INFO`` cryptid
  (App Store encryption), minimum OS.
* **Bundled code**: embedded frameworks (with their versions), dylibs, app
  extensions (``PlugIns/*.appex``), watch apps.
* **Strings**: printable runs of the main executable and text resources
  (plist/json/js/html/strings/xml/txt/config) -> URLs, hosts and secrets
  (redacted descriptors only).

Caps: input size, member count, per-member size, total bytes read,
compression ratio (zip bombs), encrypted members skipped, plist size, number
of Mach-O files and load commands. Every cap that triggers is listed in
``limits.notes``.
"""

from __future__ import annotations

import hashlib
import io
import plistlib
import re
import struct
import zipfile
import zlib
from typing import Any, Dict, List, Optional, Tuple

from app.services.reverse.textscan import Collector, printable_runs

SCHEMA = "re_ipa.v1"
MAX_INPUT_BYTES = 512 * 1024 * 1024
MAX_MEMBERS = 30_000
MAX_PLIST_BYTES = 4 * 1024 * 1024
MAX_PROVISION_BYTES = 2 * 1024 * 1024
MAX_EXEC_BYTES = 128 * 1024 * 1024
MAX_TEXT_BYTES = 2 * 1024 * 1024
MAX_TEXT_FILES = 400
MAX_READ_TOTAL = 384 * 1024 * 1024
MAX_RATIO = 200
MAX_MACHO_FILES = 64
MAX_MACHO_PROBES = 4_000
HEADER_WINDOW = 256 * 1024
MAX_LOAD_COMMANDS = 512
MAX_FRAMEWORKS = 200
TEXT_SUFFIXES = (".plist", ".json", ".js", ".html", ".htm", ".strings", ".xml", ".txt", ".conf", ".cfg",
                 ".config", ".env", ".yaml", ".yml", ".properties", ".entitlements")

CPU_TYPES = {7: "i386", 0x01000007: "x86_64", 12: "arm", 0x0100000C: "arm64", 0x0200000C: "arm64_32"}
ARM_SUBTYPES = {5: "armv4t", 6: "armv6", 9: "armv7", 11: "armv7s", 12: "armv7k"}
FILE_TYPES = {1: "object", 2: "execute", 6: "dylib", 7: "dylinker", 8: "bundle", 10: "dsym", 11: "kext_bundle"}
MH_PIE = 0x200000
LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB = 0xC, 0x80000018, 0x8000001F
LC_RPATH = 0x8000001C
LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64 = 0x21, 0x2C
LC_VERSION_MIN_IPHONEOS, LC_BUILD_VERSION = 0x25, 0x32
_APP_RE = re.compile(r"^Payload/([^/]+\.app)/")


class IpaError(ValueError):
    pass


# --------------------------------------------------------------- Mach-O


def _cpu(cputype: int, subtype: int) -> str:
    name = CPU_TYPES.get(cputype, f"cpu_{cputype:#x}")
    sub = subtype & 0x00FFFFFF
    if cputype == 0x0100000C and sub == 2:
        return "arm64e"
    if cputype == 12:
        return ARM_SUBTYPES.get(sub, "arm")
    return name


def _version(value: int) -> str:
    return f"{value >> 16}.{(value >> 8) & 0xFF}.{value & 0xFF}"


def _thin(data: bytes, offset: int, notes: List[str], label: str) -> Optional[Dict[str, Any]]:
    """One Mach-O header at ``offset`` within ``data`` (the read window)."""
    if offset + 28 > len(data):
        return None
    magic = data[offset:offset + 4]
    if magic == b"\xce\xfa\xed\xfe":
        bits, header = 32, 28
    elif magic == b"\xcf\xfa\xed\xfe":
        bits, header = 64, 32
    else:
        return None
    cputype, subtype, filetype, ncmds, sizeofcmds, flags = struct.unpack_from("<iiIIII", data, offset + 4)
    out: Dict[str, Any] = {"arch": _cpu(cputype & 0xFFFFFFFF, subtype & 0xFFFFFFFF), "bits": bits,
                           "filetype": FILE_TYPES.get(filetype, str(filetype)), "pie": bool(flags & MH_PIE),
                           "ncmds": ncmds, "dylibs": [], "rpaths": []}
    pos = offset + header
    end = min(len(data), pos + sizeofcmds)
    if pos + sizeofcmds > len(data):
        notes.append(f"{label}: load commands extend past the {HEADER_WINDOW // 1024} KiB header window; "
                     "partial")
    for _ in range(min(ncmds, MAX_LOAD_COMMANDS)):
        if pos + 8 > end:
            break
        cmd, size = struct.unpack_from("<II", data, pos)
        if size < 8 or pos + size > end:
            break
        if cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_RPATH) and size >= 12:
            (name_off,) = struct.unpack_from("<I", data, pos + 8)
            if 8 <= name_off < size:
                raw = data[pos + name_off:pos + size].split(b"\x00", 1)[0]
                text = raw.decode("utf-8", "replace")[:300]
                if cmd == LC_RPATH:
                    out["rpaths"].append(text)
                else:
                    out["dylibs"].append(text + (" (weak)" if cmd == LC_LOAD_WEAK_DYLIB else ""))
        elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64) and size >= 20:
            _off, _size, cryptid = struct.unpack_from("<III", data, pos + 8)
            out["encrypted"] = bool(cryptid)
        elif cmd == LC_VERSION_MIN_IPHONEOS and size >= 16:
            out["min_os"] = _version(struct.unpack_from("<I", data, pos + 8)[0])
        elif cmd == LC_BUILD_VERSION and size >= 24:
            platform, minos = struct.unpack_from("<II", data, pos + 8)
            out["min_os"] = _version(minos)
            out["platform"] = platform
        pos += size
    out["dylibs"] = out["dylibs"][:200]
    out["rpaths"] = out["rpaths"][:50]
    return out


def parse_macho(window: bytes, label: str = "") -> Optional[Dict[str, Any]]:
    """Mach-O header facts from the first bytes of a file, or None if it is not one.

    Fat binaries list every slice's architecture from the fat header; slices
    whose header lies inside the window are parsed in full."""
    notes: List[str] = []
    magic = window[:4]
    if magic in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        if len(window) < 8:
            return None
        (nfat,) = struct.unpack_from(">I", window, 4)
        if not 0 < nfat <= 20:  # 0xCAFEBABE is also a Java class file (major >= 45)
            return None
        wide = magic == b"\xca\xfe\xba\xbf"
        entry = 32 if wide else 20
        slices = []
        for i in range(nfat):
            pos = 8 + i * entry
            if pos + entry > len(window):
                break
            if wide:
                cputype, subtype, offset, size = struct.unpack_from(">iiQQ", window, pos)
            else:
                cputype, subtype, offset, size = struct.unpack_from(">iiII", window, pos)
            item = {"arch": _cpu(cputype & 0xFFFFFFFF, subtype & 0xFFFFFFFF), "offset": offset, "size": size}
            parsed = _thin(window, offset, notes, f"{label}[{item['arch']}]") if offset < len(window) else None
            if parsed:
                item.update({k: v for k, v in parsed.items() if k != "arch"})
            else:
                item["header"] = "outside the read window"
            slices.append(item)
        if not slices:
            return None
        return {"format": "fat", "archs": [s["arch"] for s in slices], "slices": slices, "notes": notes}
    parsed = _thin(window, 0, notes, label)
    if not parsed:
        return None
    return {"format": "thin", "archs": [parsed["arch"]], "slices": [parsed], "notes": notes}


# ------------------------------------------------------------- plists


def _plist(data: bytes) -> Dict[str, Any]:
    try:
        value = plistlib.loads(data)
    except Exception as exc:  # plistlib raises several types on bad input
        raise IpaError(f"unreadable plist: {type(exc).__name__}") from None
    if not isinstance(value, dict):
        raise IpaError("plist root is not a dictionary")
    return value


def _strs(value: Any, limit: int = 200) -> List[str]:
    if isinstance(value, str):
        return [value[:300]]
    if isinstance(value, (list, tuple)):
        return [str(v)[:300] for v in value if isinstance(v, (str, int))][:limit]
    return []


def _ats(info: Dict[str, Any], collector: Collector) -> Dict[str, Any]:
    raw = info.get("NSAppTransportSecurity")
    if not isinstance(raw, dict):
        return {"present": False, "risks": []}
    out: Dict[str, Any] = {"present": True, "risks": [], "exception_domains": []}
    for key in ("NSAllowsArbitraryLoads", "NSAllowsArbitraryLoadsInWebContent",
                "NSAllowsArbitraryLoadsForMedia", "NSAllowsLocalNetworking"):
        if key in raw:
            out[key] = bool(raw.get(key))
    if out.get("NSAllowsArbitraryLoads"):
        out["risks"].append("NSAllowsArbitraryLoads: cleartext HTTP and weak TLS allowed for all domains")
    if out.get("NSAllowsArbitraryLoadsInWebContent"):
        out["risks"].append("NSAllowsArbitraryLoadsInWebContent: web views may load insecure content")
    domains = raw.get("NSExceptionDomains")
    if isinstance(domains, dict):
        for domain, conf in list(domains.items())[:200]:
            conf = conf if isinstance(conf, dict) else {}
            insecure = bool(conf.get("NSExceptionAllowsInsecureHTTPLoads")
                            or conf.get("NSTemporaryExceptionAllowsInsecureHTTPLoads")
                            or conf.get("NSThirdPartyExceptionAllowsInsecureHTTPLoads"))
            tls = conf.get("NSExceptionMinimumTLSVersion") or conf.get("NSTemporaryExceptionMinimumTLSVersion")
            no_fs = conf.get("NSExceptionRequiresForwardSecrecy") is False
            item = {"domain": str(domain)[:253], "include_subdomains": bool(conf.get("NSIncludesSubdomains")),
                    "allows_insecure_http": insecure, "minimum_tls": str(tls) if tls else None,
                    "requires_forward_secrecy": not no_fs}
            out["exception_domains"].append(item)
            collector.add_host(str(domain), "Info.plist:NSAppTransportSecurity")
            if insecure:
                out["risks"].append(f"{domain}: cleartext HTTP allowed"
                                    + (" (with subdomains)" if item["include_subdomains"] else ""))
            if tls and str(tls) in ("TLSv1.0", "TLSv1.1"):
                out["risks"].append(f"{domain}: minimum TLS {tls}")
    return out


def _bundle_info(info: Dict[str, Any], collector: Collector) -> Dict[str, Any]:
    schemes: List[str] = []
    for item in info.get("CFBundleURLTypes") or []:
        if isinstance(item, dict):
            schemes.extend(_strs(item.get("CFBundleURLSchemes")))
    usage = {k: str(v)[:300] for k, v in info.items() if isinstance(k, str) and k.endswith("UsageDescription")}
    families = {1: "iphone", 2: "ipad", 3: "tv", 4: "watch", 6: "mac_catalyst", 7: "vision"}
    return {
        "bundle_id": str(info.get("CFBundleIdentifier") or ""),
        "name": str(info.get("CFBundleDisplayName") or info.get("CFBundleName") or ""),
        "version": str(info.get("CFBundleShortVersionString") or ""),
        "build": str(info.get("CFBundleVersion") or ""),
        "minimum_os": str(info.get("MinimumOSVersion") or ""),
        "executable": str(info.get("CFBundleExecutable") or ""),
        "device_families": [families.get(v, str(v)) for v in (info.get("UIDeviceFamily") or [])
                            if isinstance(v, int)],
        "url_schemes": sorted(set(schemes))[:100],
        "queried_schemes": _strs(info.get("LSApplicationQueriesSchemes"), 200),
        "background_modes": _strs(info.get("UIBackgroundModes")),
        "usage_descriptions": dict(sorted(usage.items())[:60]),
        "file_sharing": bool(info.get("UIFileSharingEnabled")),
        "ats": _ats(info, collector),
    }


def _provision(blob: bytes) -> Dict[str, Any]:
    start = blob.find(b"<?xml")
    end = blob.find(b"</plist>", start)
    if start < 0 or end < 0:
        raise IpaError("no plist in embedded.mobileprovision")
    doc = _plist(blob[start:end + len(b"</plist>")])
    ent = doc.get("Entitlements") if isinstance(doc.get("Entitlements"), dict) else {}
    devices = doc.get("ProvisionedDevices")
    if doc.get("ProvisionsAllDevices"):
        kind = "enterprise"
    elif devices and ent.get("get-task-allow"):
        kind = "development"
    elif devices:
        kind = "ad_hoc"
    else:
        kind = "app_store"
    expiry = doc.get("ExpirationDate")
    return {
        "name": str(doc.get("Name") or "")[:200],
        "team": _strs(doc.get("TeamIdentifier"))[:5],
        "team_name": str(doc.get("TeamName") or "")[:200],
        "kind": kind,
        "provisioned_devices": len(devices) if isinstance(devices, list) else 0,
        "expires": expiry.isoformat() if hasattr(expiry, "isoformat") else None,
        "entitlements": {
            "application_identifier": str(ent.get("application-identifier") or ""),
            "get_task_allow": bool(ent.get("get-task-allow")),
            "aps_environment": str(ent.get("aps-environment") or "") or None,
            "associated_domains": _strs(ent.get("com.apple.developer.associated-domains")),
            "keychain_groups": _strs(ent.get("keychain-access-groups")),
            "app_groups": _strs(ent.get("com.apple.security.application-groups")),
        },
    }


# ---------------------------------------------------------------- zip


class _Budget:
    def __init__(self) -> None:
        self.read = 0
        self.notes: List[str] = []

    def note(self, text: str) -> None:
        if text not in self.notes and len(self.notes) < 60:
            self.notes.append(text)


def _read(zf: zipfile.ZipFile, info: zipfile.ZipInfo, cap: int, budget: _Budget,
          prefix_only: int = 0) -> Optional[bytes]:
    """A bounded member read; ``prefix_only`` reads just the first bytes."""
    if info.flag_bits & 0x1:
        budget.note(f"{info.filename}: encrypted, skipped")
        return None
    want = min(prefix_only, info.file_size) if prefix_only else info.file_size
    if not prefix_only and info.file_size > cap:
        budget.note(f"{info.filename}: {info.file_size} bytes exceeds the {cap} byte cap, skipped")
        return None
    if info.file_size > 1024 * 1024 and info.compress_size and info.file_size / info.compress_size > MAX_RATIO:
        budget.note(f"{info.filename}: compression ratio above {MAX_RATIO}:1, skipped")
        return None
    if budget.read + want > MAX_READ_TOTAL:
        budget.note("total read budget reached; remaining members skipped")
        return None
    try:
        with zf.open(info) as handle:
            data = handle.read(want + (0 if prefix_only else 1))
    except (zipfile.BadZipFile, NotImplementedError, OSError, EOFError, RuntimeError,
            zlib.error) as exc:  # q3: zlib.error (corrupt deflate) escaped before
        budget.note(f"{info.filename}: unreadable ({type(exc).__name__})")
        return None
    if not prefix_only and len(data) > info.file_size:
        budget.note(f"{info.filename}: larger than declared, skipped")
        return None
    budget.read += len(data)
    return data


def _app_root(names: List[str]) -> str:
    roots = sorted({m.group(1) for n in names for m in [_APP_RE.match(n)] if m})
    if not roots:
        raise IpaError("no Payload/<Name>.app/ directory: not an IPA")
    return f"Payload/{roots[0]}/"


def analyze(data: bytes, name: str = "") -> Dict[str, Any]:
    if len(data) > MAX_INPUT_BYTES:
        raise IpaError(f"input larger than {MAX_INPUT_BYTES // (1024 * 1024)} MiB")
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError) as exc:
        raise IpaError(f"not a zip archive ({exc})") from None
    budget = _Budget()
    collector = Collector()
    infos = zf.infolist()
    if len(infos) > MAX_MEMBERS:
        budget.note(f"{len(infos)} members; only the first {MAX_MEMBERS} are read")
        infos = infos[:MAX_MEMBERS]
    by_name = {i.filename: i for i in infos}
    root = _app_root(list(by_name))
    out: Dict[str, Any] = {"schema": SCHEMA, "kind": "ipa",
                           "input": {"name": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()},
                           "app": root[len("Payload/"):-1], "members": len(infos), "errors": []}

    info_member = by_name.get(root + "Info.plist")
    info: Dict[str, Any] = {}
    if info_member is None:
        out["errors"].append("Info.plist missing")
    else:
        blob = _read(zf, info_member, MAX_PLIST_BYTES, budget)
        if blob is not None:
            try:
                info = _plist(blob)
                out["info_plist_format"] = "binary" if blob.startswith(b"bplist") else "xml"
            except IpaError as exc:
                out["errors"].append(f"Info.plist: {exc}")
    out["bundle"] = _bundle_info(info, collector)
    if info:
        collector.scan_strings((str(v) for v in _flatten(info)), "Info.plist")

    prov = by_name.get(root + "embedded.mobileprovision")
    if prov is not None:
        blob = _read(zf, prov, MAX_PROVISION_BYTES, budget)
        if blob is not None:
            try:
                out["provisioning"] = _provision(blob)
                for entry in out["provisioning"]["entitlements"]["associated_domains"]:
                    host = entry.split(":", 1)[-1].split("?", 1)[0]
                    collector.add_host(host.lstrip("*."), "embedded.mobileprovision")
            except IpaError as exc:
                out["errors"].append(f"embedded.mobileprovision: {exc}")

    # Bundled code: frameworks, dylibs, extensions, watch apps.
    frameworks: Dict[str, Dict[str, Any]] = {}
    extensions, watch = set(), set()
    for member in by_name:
        if not member.startswith(root):
            continue
        rel = member[len(root):]
        parts = rel.split("/")
        if parts[0] == "Frameworks" and len(parts) > 1 and parts[1]:
            key = parts[1]
            if key.endswith((".framework", ".dylib")) and key not in frameworks:
                if len(frameworks) >= MAX_FRAMEWORKS:
                    budget.note(f"more than {MAX_FRAMEWORKS} frameworks; rest not listed")
                    continue
                frameworks[key] = {"name": key, "kind": "framework" if key.endswith(".framework") else "dylib"}
        elif parts[0] == "PlugIns" and len(parts) > 1 and parts[1].endswith(".appex"):
            extensions.add(parts[1])
        elif parts[0] == "Watch" and len(parts) > 1 and parts[1].endswith(".app"):
            watch.add(parts[1])
    for key, item in frameworks.items():
        plist_member = by_name.get(f"{root}Frameworks/{key}/Info.plist")
        if plist_member is not None and item["kind"] == "framework":
            blob = _read(zf, plist_member, 512 * 1024, budget)
            try:
                fw = _plist(blob) if blob else {}
                item.update({"bundle_id": str(fw.get("CFBundleIdentifier") or ""),
                             "version": str(fw.get("CFBundleShortVersionString") or "")})
            except IpaError:
                pass
    out["frameworks"] = sorted(frameworks.values(), key=lambda f: f["name"])
    out["extensions"] = sorted(extensions)[:100]
    out["watch_apps"] = sorted(watch)[:10]

    # Mach-O headers: probe candidate files (no extension, .dylib, framework binaries).
    executable = out["bundle"]["executable"]
    main_path = root + executable if executable else ""
    machos: List[Dict[str, Any]] = []
    probes = 0
    for member, item in by_name.items():
        if not member.startswith(root) or member.endswith("/") or item.file_size < 28:
            continue
        base = member.rsplit("/", 1)[-1]
        if "." in base and not base.endswith(".dylib"):
            continue
        if probes >= MAX_MACHO_PROBES or len(machos) >= MAX_MACHO_FILES:
            budget.note("Mach-O probe cap reached; remaining binaries not listed")
            break
        probes += 1
        window = _read(zf, item, 0, budget, prefix_only=HEADER_WINDOW)
        if not window:
            continue
        parsed = parse_macho(window, member[len(root):])
        if parsed:
            parsed["path"] = member[len(root):]
            parsed["size"] = item.file_size
            parsed["main"] = member == main_path
            machos.append(parsed)
    machos.sort(key=lambda m: (not m["main"], m["path"]))
    out["binaries"] = machos
    main = next((m for m in machos if m["main"]), None)
    out["main_binary"] = ({"path": main["path"], "archs": main["archs"],
                           "encrypted": any(s.get("encrypted") for s in main["slices"]),
                           "pie": all(s.get("pie", False) for s in main["slices"] if "pie" in s),
                           "min_os": next((s.get("min_os") for s in main["slices"] if s.get("min_os")), None)}
                          if main else None)
    if main is None and executable:
        out["errors"].append(f"main executable {executable} not found or not Mach-O")

    # Strings: main executable plus text resources.
    if main_path and main_path in by_name:
        blob = _read(zf, by_name[main_path], MAX_EXEC_BYTES, budget)
        if blob is not None:
            runs = printable_runs(blob)
            out["executable_strings"] = len(runs)
            collector.scan_strings(runs, executable)
    texts = 0
    for member, item in by_name.items():
        if not member.startswith(root) or not member.lower().endswith(TEXT_SUFFIXES):
            continue
        if member in (root + "Info.plist",):
            continue
        if texts >= MAX_TEXT_FILES:
            budget.note(f"more than {MAX_TEXT_FILES} text resources; rest not scanned")
            break
        blob = _read(zf, item, MAX_TEXT_BYTES, budget)
        if blob is None:
            continue
        texts += 1
        rel = member[len(root):]
        if blob.startswith(b"bplist"):
            try:
                collector.scan_strings((str(v) for v in _flatten(_plist(blob))), rel)
            except IpaError:
                pass
            continue
        collector.scan(blob.decode("utf-8", "replace"), rel)
    out["text_resources_scanned"] = texts
    out.update(collector.as_dict())
    out["limits"] = {"notes": budget.notes, "read_bytes": budget.read}
    return out


def _flatten(value: Any, limit: int = 20_000) -> List[Any]:
    """Scalar keys and values of a plist, iteratively, with a global item cap
    (binary plists can share one object many times; never expand that)."""
    out: List[Any] = []
    stack: List[Tuple[Any, int]] = [(value, 0)]
    seen = 0
    while stack and len(out) < limit and seen < 4 * limit:
        item, depth = stack.pop()
        seen += 1
        if depth > 20:
            continue
        if isinstance(item, dict):
            room = max(0, limit - len(stack))
            for k, v in list(item.items())[:room]:
                out.append(k)
                stack.append((v, depth + 1))
        elif isinstance(item, (list, tuple)):
            room = max(0, limit - len(stack))
            stack.extend((v, depth + 1) for v in list(item)[:room])
        elif not isinstance(item, (bytes, bytearray)):
            out.append(item)
    return out[:limit]


def is_ipa(data: bytes) -> bool:
    if data[:2] != b"PK":
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            return any(_APP_RE.match(n) for n in zf.namelist()[:MAX_MEMBERS])
    except (zipfile.BadZipFile, OSError):
        return False


def summarize(doc: Dict[str, Any]) -> Dict[str, Any]:
    bundle = doc.get("bundle") or {}
    return {
        "schema": doc["schema"], "kind": "ipa", "input": doc["input"], "app": doc.get("app"),
        "bundle": {k: bundle.get(k) for k in ("bundle_id", "name", "version", "build", "minimum_os",
                                              "executable", "url_schemes", "queried_schemes",
                                              "background_modes", "file_sharing")},
        "usage_descriptions": sorted((bundle.get("usage_descriptions") or {}).keys()),
        "ats": bundle.get("ats"),
        "provisioning": doc.get("provisioning"),
        "main_binary": doc.get("main_binary"),
        "binaries": [{"path": b["path"], "archs": b["archs"], "format": b["format"]}
                     for b in (doc.get("binaries") or [])[:30]],
        "frameworks": [f"{f['name']} {f.get('version') or ''}".strip() for f in doc.get("frameworks", [])][:60],
        "extensions": doc.get("extensions", []),
        "urls": [u["url"] for u in doc.get("urls", [])][:50],
        "hosts": [h["host"] for h in doc.get("hosts", [])][:80],
        "secrets": doc.get("secrets", [])[:30],
        "limits": doc.get("limits", {}), "errors": doc.get("errors", [])[:10],
    }


__all__ = ["IpaError", "analyze", "is_ipa", "parse_macho", "summarize"]
