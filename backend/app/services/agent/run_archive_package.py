"""Run archive package format: build and verify (standard library only).

No database or application imports, so ``scripts/verify_run_archive.py`` can
check a package on any machine.

A package is a gzip-compressed tar file holding regular files only:

* ``manifest.json``: ``{"format": "prowl-run-archive", "version": 1,
  "session_id", "organization_id", "created_at", "files": [{"path", "sha256",
  "size"}], ...}``
* every file the manifest lists, under ``data/``;
* optionally ``manifest.sig.json``: signatures over the exact manifest bytes
  (``{"format": "prowl-run-archive-signature", "manifest_sha256",
  "hmac": {"alg": "HMAC-SHA256", "key_id", "value"},
  "ed25519": {"key_id", "public_key", "signature"}}``).

Signing keys are derived from a secret (the platform ``SECRET_KEY``) with
HKDF-SHA256 and fixed labels, so no key has to be stored:

* HMAC-SHA256 key: label ``prowl-run-archive/manifest-hmac/v1``; checking it
  needs the secret.
* Ed25519 key (only when ``cryptography`` is installed): the 32-byte seed has
  label ``prowl-run-archive/manifest-ed25519/v1``. Checking needs only the
  public key (``GET /api/v1/agent/archives/signing-key``).

A signature is checked against a key the verifier supplies, never against the
public key embedded in the package. A forged package whose manifest is
internally consistent fails the signature check: the forger cannot produce a
valid HMAC or Ed25519 signature for the new manifest without the secret.

Verification fails on: a missing or extra member, a size or SHA-256 mismatch,
a link, device or directory member, an absolute or ``..`` path, a duplicate
name, an oversized member, or (when given) a package or manifest digest that
differs from the recorded one.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import hmac as _hmac
import io
import json
import tarfile
from pathlib import PurePosixPath
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

FORMAT = "prowl-run-archive"
VERSION = 1
MANIFEST = "manifest.json"
SIGNATURE = "manifest.sig.json"
SIGNATURE_FORMAT = "prowl-run-archive-signature"
HMAC_LABEL = b"prowl-run-archive/manifest-hmac/v1"
ED25519_LABEL = b"prowl-run-archive/manifest-ed25519/v1"
HKDF_SALT = b"prowl-run-archive"
DATA_PREFIX = "data/"
MAX_MEMBER_BYTES = 512 * 1024 * 1024
MAX_MEMBERS = 20_000


class ArchiveError(Exception):
    """The package is malformed or does not match its manifest."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


# ---------------------------------------------------------------------------
# Keys and signatures
# ---------------------------------------------------------------------------


def hkdf_sha256(ikm: bytes, info: bytes, length: int = 32, salt: bytes = HKDF_SALT) -> bytes:
    """RFC 5869 HKDF with SHA-256 (extract, then expand)."""
    prk = _hmac.new(salt or b"\x00" * 32, ikm, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = _hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def derive_hmac_key(secret: str) -> bytes:
    if not secret:
        raise ArchiveError("a secret is required to derive the archive HMAC key")
    return hkdf_sha256(secret.encode("utf-8"), HMAC_LABEL)


def derive_ed25519_seed(secret: str) -> bytes:
    if not secret:
        raise ArchiveError("a secret is required to derive the archive signing key")
    return hkdf_sha256(secret.encode("utf-8"), ED25519_LABEL)


def key_id(material: bytes) -> str:
    """Short public identifier of a key (never the key itself)."""
    return hashlib.sha256(b"key-id:" + material).hexdigest()[:16]


def hmac_manifest(manifest_bytes: bytes, key: bytes) -> str:
    return _hmac.new(key, manifest_bytes, hashlib.sha256).hexdigest()


def load_public_key(text: str) -> bytes:
    """Raw 32-byte Ed25519 public key from base64 (raw) or a PEM block."""
    text = (text or "").strip()
    if "BEGIN PUBLIC KEY" in text:
        body = "".join(line for line in text.splitlines() if line and "-----" not in line)
        der = base64.b64decode(body)
        # SubjectPublicKeyInfo for Ed25519 is a fixed 12-byte prefix + 32 bytes.
        if len(der) != 44 or der[:12] != bytes.fromhex("302a300506032b6570032100"):
            raise ArchiveError("PEM is not an Ed25519 public key")
        return der[12:]
    try:
        raw = base64.b64decode(text, validate=True)
    except ValueError:
        raise ArchiveError("public key is not base64 or PEM") from None
    if len(raw) != 32:
        raise ArchiveError("Ed25519 public key must be 32 bytes")
    return raw


def _ed25519_verify(public_key: bytes, signature: bytes, data: bytes) -> bool:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        raise ArchiveError("checking an Ed25519 signature needs the 'cryptography' package") from None
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, data)
        return True
    except (InvalidSignature, ValueError):
        return False


def _by_key_id(single: Optional[bytes], many: Optional[Iterable[bytes]]) -> Dict[str, bytes]:
    keys = [k for k in ([single] if single is not None else []) + list(many or []) if k]
    out: Dict[str, bytes] = {}
    for key in keys:
        out.setdefault(key_id(key), key)
    return out


def check_signature(manifest_bytes: bytes, signature: Optional[Dict[str, Any]], *,
                    hmac_key: Optional[bytes] = None,
                    public_key: Optional[bytes] = None,
                    hmac_keys: Optional[Iterable[bytes]] = None,
                    public_keys: Optional[Iterable[bytes]] = None) -> Dict[str, Any]:
    """Status per method: valid | invalid | absent | unknown_key | not_checked.

    ``hmac_keys`` / ``public_keys`` hold a key history (current and previous
    keys after a SECRET_KEY rotation): the signature's ``key_id`` picks the key.
    """
    hmac_by_id = _by_key_id(hmac_key, hmac_keys)
    public_by_id = _by_key_id(public_key, public_keys)
    sig = signature if isinstance(signature, dict) else {}
    result: Dict[str, Any] = {"present": bool(sig), "hmac": "not_checked", "ed25519": "not_checked",
                              "hmac_key_id": None, "ed25519_key_id": None}
    if sig and (sig.get("format") != SIGNATURE_FORMAT
                or sig.get("manifest_sha256") != sha256_bytes(manifest_bytes)):
        result["hmac"] = result["ed25519"] = "invalid"
        result["error"] = "signature does not refer to this manifest"
        return result
    mac = sig.get("hmac") if isinstance(sig.get("hmac"), dict) else None
    result["hmac_key_id"] = (mac or {}).get("key_id")
    if hmac_by_id:
        if mac is None:
            result["hmac"] = "absent"
        elif mac.get("key_id") not in hmac_by_id:
            result["hmac"] = "unknown_key"
        else:
            expected = hmac_manifest(manifest_bytes, hmac_by_id[mac.get("key_id")])
            result["hmac"] = "valid" if _hmac.compare_digest(expected, str(mac.get("value") or "")) else "invalid"
    ed = sig.get("ed25519") if isinstance(sig.get("ed25519"), dict) else None
    result["ed25519_key_id"] = (ed or {}).get("key_id")
    if public_by_id:
        if ed is None:
            result["ed25519"] = "absent"
        elif ed.get("key_id") not in public_by_id:
            result["ed25519"] = "unknown_key"
        else:
            try:
                raw_sig = base64.b64decode(str(ed.get("signature") or ""), validate=True)
            except ValueError:
                raw_sig = b""
            result["ed25519"] = ("valid" if _ed25519_verify(public_by_id[ed.get("key_id")], raw_sig,
                                                            manifest_bytes) else "invalid")
    return result


Signer = Callable[[bytes], Dict[str, Any]]


def _safe_name(name: str) -> bool:
    if not name or "\\" in name or "\x00" in name:
        return False
    path = PurePosixPath(name)
    return not path.is_absolute() and ".." not in path.parts and str(path) == name


def build_package(files: Iterable[Tuple[str, bytes]], meta: Dict[str, Any], *,
                  signer: Optional[Signer] = None) -> Tuple[bytes, Dict[str, Any]]:
    """Return (package bytes, manifest). ``files`` paths are relative to ``data/``.

    ``signer(manifest_bytes)`` returns the signature document stored as
    ``manifest.sig.json`` (see the module docstring).
    """
    entries: List[Dict[str, Any]] = []
    blobs: List[Tuple[str, bytes]] = []
    seen = set()
    for rel, data in files:
        name = DATA_PREFIX + rel
        if not _safe_name(name) or name in seen:
            raise ArchiveError(f"unsafe or duplicate file name: {rel!r}")
        seen.add(name)
        entries.append({"path": name, "sha256": sha256_bytes(data), "size": len(data)})
        blobs.append((name, data))
    manifest = {"format": FORMAT, "version": VERSION, **meta,
                "files": sorted(entries, key=lambda e: e["path"])}
    manifest_bytes = json.dumps(manifest, sort_keys=True, indent=1).encode()
    head = [(MANIFEST, manifest_bytes)]
    if signer is not None:
        signature = {"format": SIGNATURE_FORMAT, "version": 1,
                     "manifest_sha256": sha256_bytes(manifest_bytes), **signer(manifest_bytes)}
        head.append((SIGNATURE, json.dumps(signature, sort_keys=True, indent=1).encode()))
    raw = io.BytesIO()
    # mtime=0 and fixed member metadata: the same content gives the same bytes.
    with gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
            for name, data in head + sorted(blobs):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o600
                info.mtime = 0
                tar.addfile(info, io.BytesIO(data))
    return raw.getvalue(), manifest


def read_package(path: str) -> Tuple[Dict[str, Any], Dict[str, bytes]]:
    """Read and fully verify a package; returns (manifest, {path: bytes})."""
    members: Dict[str, bytes] = {}
    try:
        with tarfile.open(path, mode="r:gz") as tar:
            count = 0
            for info in tar:
                count += 1
                if count > MAX_MEMBERS:
                    raise ArchiveError("too many members")
                if not info.isreg():
                    raise ArchiveError(f"member {info.name!r} is not a regular file")
                if not _safe_name(info.name):
                    raise ArchiveError(f"unsafe member path {info.name!r}")
                if info.name in members:
                    raise ArchiveError(f"duplicate member {info.name!r}")
                if info.size > MAX_MEMBER_BYTES:
                    raise ArchiveError(f"member {info.name!r} is too large")
                stream = tar.extractfile(info)
                members[info.name] = stream.read() if stream is not None else b""
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise ArchiveError(f"not a readable package: {exc}") from None
    raw_manifest = members.pop(MANIFEST, None)
    if raw_manifest is None:
        raise ArchiveError("manifest.json is missing")
    raw_signature = members.pop(SIGNATURE, None)
    signature = None
    if raw_signature is not None:
        try:
            signature = json.loads(raw_signature)
        except ValueError:
            raise ArchiveError("manifest.sig.json is not JSON") from None
        if not isinstance(signature, dict):
            raise ArchiveError("manifest.sig.json is not an object")
    try:
        manifest = json.loads(raw_manifest)
    except ValueError:
        raise ArchiveError("manifest.json is not JSON") from None
    if not isinstance(manifest, dict) or manifest.get("format") != FORMAT:
        raise ArchiveError("not a Prowl run archive")
    if manifest.get("version") != VERSION:
        raise ArchiveError(f"unsupported archive version {manifest.get('version')!r}")
    listed = manifest.get("files")
    if not isinstance(listed, list):
        raise ArchiveError("manifest has no file list")
    names = set()
    for entry in listed:
        if not isinstance(entry, dict):
            raise ArchiveError("bad manifest entry")
        name = entry.get("path")
        if name in names:
            raise ArchiveError(f"manifest lists {name!r} twice")
        names.add(name)
        data = members.get(name)
        if data is None:
            raise ArchiveError(f"missing file {name!r}")
        if len(data) != entry.get("size") or sha256_bytes(data) != entry.get("sha256"):
            raise ArchiveError(f"file {name!r} does not match its manifest digest")
    extra = sorted(set(members) - names)
    if extra:
        raise ArchiveError("files not in the manifest: " + ", ".join(extra[:5]))
    manifest["_manifest_sha256"] = sha256_bytes(raw_manifest)
    manifest["_manifest_bytes"] = raw_manifest
    manifest["_signature"] = signature
    return manifest, members


def verify_package(path: str, *, expect_sha256: Optional[str] = None,
                   expect_manifest_sha256: Optional[str] = None,
                   hmac_key: Optional[bytes] = None, public_key: Optional[bytes] = None,
                   strict_signature: bool = False,
                   hmac_keys: Optional[Iterable[bytes]] = None,
                   public_keys: Optional[Iterable[bytes]] = None) -> Dict[str, Any]:
    """Verify a package file. Returns a summary; raises ArchiveError on any problem.

    Any signature that is present and checked must be valid. With
    ``strict_signature``, every key that was supplied must also have produced
    a valid signature (a missing signature or one made with another key
    fails); this is how the offline CLI treats ``--public-key``.
    """
    package_sha = sha256_file(path)
    if expect_sha256 and package_sha != expect_sha256.lower():
        raise ArchiveError("package SHA-256 differs from the recorded value")
    manifest, members = read_package(path)
    if expect_manifest_sha256 and manifest["_manifest_sha256"] != expect_manifest_sha256.lower():
        raise ArchiveError("manifest SHA-256 differs from the recorded value")
    signature = check_signature(manifest["_manifest_bytes"], manifest["_signature"],
                                hmac_key=hmac_key, public_key=public_key,
                                hmac_keys=hmac_keys, public_keys=public_keys)
    for method in ("hmac", "ed25519"):
        status = signature[method]
        if status == "invalid":
            raise ArchiveError(f"manifest {method} signature is not valid"
                               + (f" ({signature['error']})" if signature.get("error") else ""))
        if strict_signature and status in ("absent", "unknown_key"):
            raise ArchiveError(f"manifest {method} signature is "
                               + ("missing" if status == "absent" else "made with a different key"))
    return {
        "ok": True,
        "sha256": package_sha,
        "manifest_sha256": manifest["_manifest_sha256"],
        "session_id": manifest.get("session_id"),
        "organization_id": manifest.get("organization_id"),
        "created_at": manifest.get("created_at"),
        "files": len(members),
        "bytes": sum(len(v) for v in members.values()),
        "signature": signature,
    }


def _pack(members: List[Tuple[str, bytes]]) -> bytes:
    raw = io.BytesIO()
    with gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
            for name, data in members:
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o600
                info.mtime = 0
                tar.addfile(info, io.BytesIO(data))
    return raw.getvalue()


def resign_package(path: str, signer: Signer) -> bytes:
    """The same package with a new ``manifest.sig.json`` (after a key rotation).

    The manifest bytes and every data file are kept exactly; only the
    signature document is replaced, so the manifest digest stays the same.
    The package itself (and its SHA-256) changes.
    """
    manifest, members = read_package(path)
    manifest_bytes = manifest["_manifest_bytes"]
    signature = {"format": SIGNATURE_FORMAT, "version": 1,
                 "manifest_sha256": sha256_bytes(manifest_bytes), **signer(manifest_bytes)}
    head = [(MANIFEST, manifest_bytes),
            (SIGNATURE, json.dumps(signature, sort_keys=True, indent=1).encode())]
    return _pack(head + sorted(members.items()))


def load_key_history(text: str) -> Tuple[List[bytes], List[str]]:
    """Ed25519 public keys from a key-history document.

    Accepts the JSON of ``GET /agent/archives/signing-key`` (current key plus
    ``history``) or of ``scripts/rekey.py --export-key-history``; returns
    (raw public keys, their key ids).
    """
    try:
        data = json.loads(text)
    except ValueError:
        raise ArchiveError("key history is not JSON") from None
    entries: List[Any] = []
    if isinstance(data, dict):
        entries.append(data.get("ed25519"))
        entries.extend(data.get("history") or [])
        entries.extend(data.get("keys") or [])
    elif isinstance(data, list):
        entries.extend(data)
    keys: List[bytes] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        entry = entry.get("ed25519") if isinstance(entry.get("ed25519"), dict) else entry
        text_key = entry.get("public_key_b64") or entry.get("public_key_pem")
        if not text_key:
            continue
        key = load_public_key(str(text_key))
        if entry.get("key_id") and entry.get("key_id") != key_id(key):
            raise ArchiveError(f"key history entry {entry.get('key_id')!r} does not match its key")
        if key not in keys:
            keys.append(key)
    if not keys:
        raise ArchiveError("key history holds no Ed25519 public key")
    return keys, [key_id(k) for k in keys]
