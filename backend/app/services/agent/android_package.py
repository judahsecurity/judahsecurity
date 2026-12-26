"""Facts about how an Android package is signed, backed up and assembled.

Signing is read, not verified: which signature schemes are present and which
certificates they name. Used by ``android_surface``.
"""

from __future__ import annotations

import hashlib
import re
import struct
import warnings
from typing import Any, BinaryIO, Callable, Dict, List, Optional
from urllib.parse import urlsplit

_BLOCK_MAGIC = b"APK Sig Block 42"
_SCHEMES = {0x7109871A: "v2", 0xF05368C0: "v3", 0x1B93AD61: "v3.1"}
MAX_SIGNING_BLOCK = 16 * 1024 * 1024
MAX_CERTIFICATES = 20
# The "testkey" certificate of the Android source tree; its private key is public.
PUBLIC_TEST_KEYS = {"a40da80a59d170caa950cf15c18c454d47a39b26989d8b640ecd745ba71bf5dc"}

PROTECTION_LEVELS = {0: "normal", 1: "dangerous", 2: "signature", 3: "signature|privileged",
                     4: "internal"}
PROTECTION_FLAGS = {
    0x10: "privileged", 0x20: "development", 0x40: "appop", 0x80: "pre23", 0x100: "installer",
    0x200: "verifier", 0x400: "preinstalled", 0x800: "setup", 0x1000: "instant",
    0x2000: "runtime", 0x4000: "oem", 0x8000: "vendorPrivileged",
}
LAUNCH_MODES = {"0": "standard", "1": "singleTop", "2": "singleTask", "3": "singleInstance",
                "4": "singleInstancePerTask"}

_META_NAME = re.compile(r"key|token|secret|passw|auth|client|app_?id|project|sender|url|uri|host|"
                        r"endpoint|server|domain|dsn|environment|debug|enabled|cert|account", re.I)
_META_SECRET = re.compile(r"key|token|secret|passw|credential|auth", re.I)


def protection_level(raw: str) -> str:
    """"signature|privileged" from the text or the number a manifest holds."""
    raw = str(raw or "").strip()
    if not raw:
        return "normal"
    try:
        value = int(raw, 0)
    except ValueError:
        return raw[:120]
    names = [PROTECTION_LEVELS.get(value & 0xF, f"level {value & 0xF}")]
    names += [name for bit, name in PROTECTION_FLAGS.items() if value & bit]
    return "|".join(names)


def metadata(name: str, value: str, is_secret: Callable[[str], bool],
             redact: Callable[[str], str]) -> Optional[Dict[str, Any]]:
    """A <meta-data> entry worth reading, its value hidden if it may be a credential."""
    if not name or not _META_NAME.search(name):
        return None
    hide = is_secret(value) or (len(value) >= 8 and not value.isdigit() and "://" not in value
                                and not value.startswith("@") and _META_SECRET.search(name))
    if "://" in value:
        try:
            parts = urlsplit(value)
            hide = hide or bool(parts.username or parts.password)
        except ValueError:
            hide = True
    row: Dict[str, Any] = {"name": name[:200]}
    if hide:
        return {**row, "value": redact(value), "redacted": True,
                "sha256": hashlib.sha256(value.encode()).hexdigest()}
    return {**row, "value": value[:500]}


def backup_rules(root: Any, source: str) -> Dict[str, Any]:
    """What a <full-backup-content> or <data-extraction-rules> file lets out."""
    sections = {}
    groups = [("full-backup", root)] if root.tag == "full-backup-content" else [
        (n.tag, n) for n in root.children if n.tag in ("cloud-backup", "device-transfer")]
    for name, node in groups:
        sections[name] = [
            {"rule": n.tag, "domain": n.attrs.get("domain", "")[:60], "path": n.attrs.get("path", "")[:200]}
            for n in node.children if n.tag in ("include", "exclude")][:100]
    return {"source": source, "kind": root.tag, "sections": sections}


def _certificate(der: bytes) -> Dict[str, Any]:
    from cryptography import x509

    row: Dict[str, Any] = {"sha256": hashlib.sha256(der).hexdigest()}
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            cert = x509.load_der_x509_certificate(der)
            key = cert.public_key()
            row.update(subject=cert.subject.rfc4514_string()[:300],
                       issuer=cert.issuer.rfc4514_string()[:300],
                       not_before=cert.not_valid_before_utc.isoformat(),
                       not_after=cert.not_valid_after_utc.isoformat(),
                       key=f"{type(key).__name__.replace('PublicKey', '').strip('_')} "
                           f"{getattr(key, 'key_size', '')}".strip(),
                       debug="CN=Android Debug" in cert.subject.rfc4514_string())
    except Exception as exc:  # any malformed certificate
        row["error"] = f"unreadable certificate ({type(exc).__name__})"
    return row


def _chunk(data: bytes, off: int) -> tuple:
    """A length-prefixed piece and the offset after it."""
    size = struct.unpack_from("<I", data, off)[0]
    end = off + 4 + size
    if end > len(data):
        raise ValueError("signing block cut short")
    return data[off + 4:end], end


def _block_certificates(value: bytes) -> List[bytes]:
    out = []
    signers, _ = _chunk(value, 0)
    at = 0
    while at < len(signers) and len(out) <= MAX_CERTIFICATES:
        signer, at = _chunk(signers, at)
        signed, _ = _chunk(signer, 0)
        _digests, pos = _chunk(signed, 0)
        certs, _ = _chunk(signed, pos)
        pos = 0
        while pos < len(certs) and len(out) <= MAX_CERTIFICATES:
            cert, pos = _chunk(certs, pos)
            out.append(cert)
    return out


def signing(handle: BinaryIO, directory_offset: int, names: List[str],
            read: Callable[[str], Optional[bytes]]) -> Dict[str, Any]:
    """Signature schemes and certificates of one APK. ``directory_offset`` is
    where the ZIP's central directory starts: the signing block sits before it."""
    schemes: List[str] = []
    found: Dict[bytes, None] = {}
    errors: List[str] = []
    v1 = [n for n in names if re.fullmatch(r"META-INF/[^/]+\.(RSA|DSA|EC)", n, re.I)]
    if v1:
        schemes.append("v1")
        from cryptography.hazmat.primitives.serialization import Encoding, pkcs7

        for name in v1[:5]:
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    for cert in pkcs7.load_der_pkcs7_certificates(read(name) or b""):
                        found[cert.public_bytes(Encoding.DER)] = None
            except Exception as exc:
                errors.append(f"{name}: {type(exc).__name__}")
    try:
        handle.seek(max(0, directory_offset - 24))
        footer = handle.read(24)
        if directory_offset >= 32 and footer[8:] == _BLOCK_MAGIC:
            size = struct.unpack("<Q", footer[:8])[0]
            if not 24 <= size <= min(MAX_SIGNING_BLOCK, directory_offset - 8):
                raise ValueError("signing block size")
            handle.seek(directory_offset - size)
            pairs = handle.read(size - 24)
            at = 0
            while at + 12 <= len(pairs):
                length, ident = struct.unpack_from("<QI", pairs, at)
                if length < 4 or at + 8 + length > len(pairs):
                    raise ValueError("signing block entry")
                scheme = _SCHEMES.get(ident)
                if scheme:
                    if scheme not in schemes:
                        schemes.append(scheme)
                    for der in _block_certificates(pairs[at + 12:at + 8 + length]):
                        found[der] = None
                at += 8 + length
    except (ValueError, struct.error, OSError) as exc:
        errors.append(str(exc)[:120])
    certs = [_certificate(der) for der in list(found)[:MAX_CERTIFICATES]]
    return {"schemes": sorted(schemes), "certificates": certs, "verified": False,
            "debug_certificate": any(c.get("debug") for c in certs),
            "public_test_key": any(c["sha256"] in PUBLIC_TEST_KEYS for c in certs),
            "certificates_truncated": len(found) > MAX_CERTIFICATES, "errors": errors}
