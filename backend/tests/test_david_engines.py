"""What David's Android, Ghidra and bbot tools read, search and refuse."""

import asyncio
import datetime
import io
import json
import struct
import zipfile

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.services.agent import bbot_recon, ghidra_headless
from app.services.agent.android_dex import CodeScan
from app.services.agent.android_surface import analyze_apk
from tests.test_david_tools import bbot_calls, call, client, run, upload  # noqa: F401

NS = 'xmlns:android="http://schemas.android.com/apk/res/android"'


def zipped(members) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for name, data in members.items():
            z.writestr(name, data)
    return out.getvalue()


# ---------- Android ----------

def dex_with_a_call(argument: str) -> bytes:
    """com.shop.Hash.run() calling MessageDigest.getInstance(argument)."""
    strings = sorted(["Lcom/shop/Hash;", "Ljava/lang/String;", "Ljava/security/MessageDigest;", "LL",
                      "V", argument, "getInstance", "run", "Hash.java"])
    at = strings.index
    types = sorted(at(s) for s in ("Lcom/shop/Hash;", "Ljava/lang/String;",
                                   "Ljava/security/MessageDigest;", "V"))
    kind = lambda s: types.index(at(s))  # noqa: E731
    sizes = [(len(strings), 4), (len(types), 4), (2, 12), (0, 8), (2, 8), (1, 32)]
    offsets, end = [], 0x70
    for count, width in sizes:
        offsets.append(end)
        end += count * width
    params = end
    data = struct.pack("<IHxx", 1, kind("Ljava/lang/String;"))
    code = params + len(data)
    units = (0x001A, at(argument), 0x1071, 0, 0x0000, 0x000E)
    data += struct.pack("<HHHHII6H", 1, 0, 1, 0, 0, len(units), *units)

    def uleb(n):
        out = b""
        while n > 0x7F:
            out, n = out + bytes([n & 0x7F | 0x80]), n >> 7
        return out + bytes([n])

    class_data = params + len(data)
    # One direct method: index 1, public static, its code.
    data += b"\x00\x00\x01\x00" + uleb(1) + uleb(9) + uleb(code)
    string_at = []
    for text in strings:
        string_at.append(params + len(data))
        data += uleb(len(text)) + text.encode() + b"\x00"
    head = bytearray(b"dex\n035\x00" + bytes(0x70 - 8))
    for n, ((count, _width), offset) in enumerate(zip(sizes, offsets)):
        struct.pack_into("<II", head, 0x38 + 8 * n, count, offset if count else 0)
    hash_, digest = kind("Lcom/shop/Hash;"), kind("Ljava/security/MessageDigest;")
    body = struct.pack(f"<{len(strings)}I", *string_at) + struct.pack(f"<{len(types)}I", *types)
    body += struct.pack("<III", at("LL"), digest, params) + struct.pack("<III", at("V"), kind("V"), 0)
    body += struct.pack("<HHI", digest, 0, at("getInstance")) + struct.pack("<HHI", hash_, 1, at("run"))
    body += struct.pack("<8I", hash_, 1, 0xFFFFFFFF, 0, at("Hash.java"), 0, class_data, 0)
    blob = bytes(head) + body + data
    head = bytearray(blob)
    struct.pack_into("<III", head, 0x20, len(blob), 0x70, 0x12345678)
    return bytes(head)


def test_code_pointers_name_the_caller_and_its_argument():
    scan = CodeScan(lambda value: False)
    scan.scan("classes.dex", dex_with_a_call("MD5"))
    result = scan.result()
    assert (result["classes_scanned"], result["methods_scanned"]) == (1, 1), result
    (pointer,) = result["pointers"]
    assert pointer["area"] == "weak_crypto" and "getInstance" in pointer["api"]
    assert pointer["arguments"] == [{"value": "MD5", "count": 1}]
    caller = pointer["callers"][0]
    assert (caller["class"], caller["method"]) == ("com.shop.Hash", "run")


def test_a_broken_dex_is_reported_and_does_not_stop_the_scan():
    good = dex_with_a_call("MD5")
    scan = CodeScan(lambda value: False)
    scan.scan("classes.dex", good[:0x90])
    broken = bytearray(good)
    struct.pack_into("<I", broken, 0x3C, 0xFFFFFFF0)
    scan.scan("classes2.dex", bytes(broken))
    scan.scan("classes3.dex", good)
    result = scan.result()
    assert result["methods_scanned"] == 1
    assert result["dex_skipped"] or result["classes_unread"] or result["methods_unread"]


def signed(apk: bytes, name: str) -> bytes:
    """``apk`` with a v2 signing block. The signature itself is not made: the
    analysis lists certificates and does not verify them."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    start = datetime.datetime(2024, 1, 1)
    der = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
           .public_key(key.public_key()).serial_number(1).not_valid_before(start)
           .not_valid_after(start + datetime.timedelta(days=9000)).sign(key, hashes.SHA256())
           .public_bytes(serialization.Encoding.DER))
    piece = lambda b: struct.pack("<I", len(b)) + b  # noqa: E731
    value = piece(piece(piece(piece(b"") + piece(piece(der)))))
    pair = struct.pack("<QI", len(value) + 4, 0x7109871A) + value
    size = struct.pack("<Q", len(pair) + 24)
    block = size + pair + size + b"APK Sig Block 42"
    tail = apk.rindex(b"PK\x05\x06")
    directory = struct.unpack_from("<I", apk, tail + 16)[0]
    out = bytearray(apk[:directory] + block + apk[directory:])
    struct.pack_into("<I", out, tail + len(block) + 16, directory + len(block))
    return bytes(out)


def test_signing_certificates_are_listed_and_a_debug_one_is_a_risk():
    apk = zipped({"AndroidManifest.xml": f'<manifest {NS} package="com.shop"/>'})
    surface = analyze_apk(signed(apk, "Android Debug"))
    signing = surface["signing"]
    assert signing["debug_certificate"] is True
    assert "Android Debug" in json.dumps(signing)
    risk = next(r for r in surface["risks"] if r["kind"] == "debug_certificate")
    assert risk["severity_hint"] == "low"
    release = analyze_apk(signed(apk, "Shop Release"))
    assert not release["signing"].get("debug_certificate")
    assert "debug_certificate" not in [r["kind"] for r in release["risks"]]


def test_meta_data_is_shown_but_a_key_in_it_is_not():
    key = "AIza" + "B" * 35
    manifest = (f'<manifest {NS} package="com.shop"><application>'
                f'<meta-data android:name="com.google.android.geo.API_KEY" android:value="{key}"/>'
                '<meta-data android:name="com.shop.environment" android:value="prod"/>'
                '</application></manifest>')
    surface = analyze_apk(zipped({"AndroidManifest.xml": manifest}))
    assert key not in json.dumps(surface["meta_data"])
    assert "prod" in json.dumps(surface["meta_data"])


def test_a_split_bundle_is_read_as_one_app():
    base = zipped({"AndroidManifest.xml": f'<manifest {NS} package="com.shop"/>'})
    feature = zipped({
        "AndroidManifest.xml": f'<manifest {NS} package="com.shop" split="pay"/>',
        "assets/pay.json": '{"u": "https://pay.example.com/v2/charge"}'})
    foreign = zipped({"AndroidManifest.xml": f'<manifest {NS} package="com.other" split="x"/>',
                      "assets/x.json": '{"u": "https://other.example.net/v1"}'})
    surface = analyze_apk(zipped({"base.apk": base, "split_pay.apk": feature, "x.apk": foreign}))
    assert surface["app"]["package"] == "com.shop"
    assert "pay.example.com" in [h["host"] for h in surface["hosts"]]
    assert "split_pay.apk!/" in json.dumps(surface["urls"])
    assert "other.example.net" not in json.dumps(surface["hosts"]), "another app's package"


# ---------- Ghidra ----------

EXPORT = {
    "functions": [
        {"name": "run_cmd", "address": "00101000", "size": 90, "calls": 2,
         "imports_called": ["recv", "system"]},
        {"name": "copy", "address": "00102000", "size": 50, "calls": 1, "imports_called": ["__strcpy_chk"]},
        {"name": "plain", "address": "00103000", "size": 10, "calls": 0, "imports_called": []},
    ],
    "strings": [{"address": "00104000", "value": "/bin/sh -c %s", "used_by": ["run_cmd"]},
                {"address": "00104100", "value": "AKIAIOSFODNN7EXAMPLE"},
                {"address": "00104200", "value": "ok"}],
    "imports": [{"name": "system", "library": "libc.so.6"}],
    "exports": [],
}


def test_functions_are_ranked_and_lists_filtered():
    q = lambda what, **k: ghidra_headless.query_export(EXPORT, what, **k)  # noqa: E731
    ranked = q("attack_surface")["items"]
    assert [f["name"] for f in ranked] == ["run_cmd", "copy"]
    assert {"command", "input"} <= set(ranked[0]["reasons"])
    assert q("attack_surface", category="memory")["total"] == 1
    assert q("attack_surface", min_score=ranked[0]["score"])["total"] == 1
    assert q("functions", search="0x102000")["items"][0]["name"] == "copy"
    assert q("imports", search="libc")["total"] == 1
    first = q("strings", limit=1)
    assert (first["total"], first["next"]) == (3, 1)
    assert q("strings", min_length=5)["total"] == 2
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(q("strings"))
    for bad in ({"what": "stack"}, {"what": "attack_surface", "band": "huge"}):
        with pytest.raises(ValueError):
            ghidra_headless.query_export(EXPORT, **bad)


def test_an_analysis_is_kept_and_decompile_uses_it(client, monkeypatch, tmp_path):  # noqa: F811
    log = tmp_path / "log"
    fake = tmp_path / "analyzeHeadless"
    fake.write_text(f"""#!/bin/sh
echo "$@" >> {log}
while [ "$1" != "-postScript" ]; do shift; done
script="$2"; out="$3"
if [ "$script" = "ProwlExport.java" ]; then
cat > "$out" <<'JSON'
{json.dumps(EXPORT)}
JSON
else
echo '[{{"asked": "00101000", "name": "run_cmd", "c": "k = \\"AKIAIOSFODNN7EXAMPLE\\";"}}]' > "$out"
fi
""")
    fake.chmod(0o755)
    monkeypatch.delenv("AGENT_GHIDRA_URL", raising=False)
    monkeypatch.setenv("AGENT_GHIDRA_HEADLESS", str(fake))
    monkeypatch.setenv("AGENT_GHIDRA_CACHE_DIR", str(tmp_path / "cache"))
    uid = upload(data=b"\x7fELF" + bytes(64), kind="binary", name="agentd")
    ask = lambda **k: call(client, "inspect_binary", {"upload_id": uid, **k}).json()  # noqa: E731

    assert call(client, "analyze_binary", {"upload_id": uid}).json()["ok"]
    listed = ask(list="strings", search="sh")
    assert listed["ok"], listed
    assert listed["result"]["items"][0]["used_by"] == ["run_cmd"]
    assert len(log.read_text().splitlines()) == 1, "searching does not analyse again"
    shown = ask(list="decompile", addresses=["0x101000"])
    assert shown["ok"], shown
    assert shown["result"]["functions"][0]["name"] == "run_cmd"
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(shown)
    runs = log.read_text()
    for bad in (["0x1; rm -rf /"], [], ["0x1"] * 6, ["-process"]):
        assert ask(list="decompile", addresses=bad)["ok"] is False, bad
    assert log.read_text() == runs, "a bad address starts nothing"


# ---------- bbot ----------

def test_the_mode_is_the_most_intrusive_modules():
    mode = bbot_recon.scan_mode
    assert mode("archived-urls") == "passive" and mode("takeover") == "active"
    assert mode("parameters") == "loud"
    assert mode("", ["robots"]) == "active" and mode("", ["robots", "nuclei"]) == "loud"
    assert mode("", ["legba"]) == "loud" and mode("default-passwords") == "loud"
    for bad in (["no_such"], ["wayback", "nuclei"]):
        with pytest.raises(ValueError):
            mode("", bad)


def test_a_scan_cleared_for_less_is_refused(client, bbot_calls):  # noqa: F811
    base = {"targets": ["example.com"], "scope": ["example.com"], "rate_limit": 5}
    for args in ({"modules": ["nuclei"]}, {"modules": ["nuclei"], "mode": "active"},
                 {"preset": "web-basic"}, {"preset": "parameters", "mode": "loud"},
                 {"modules": ["legba"], "mode": "loud", "allow_writes": True, "allow_password_checks": True}):
        assert call(client, "bbot_recon", {**base, **args}).json()["ok"] is False, args
    assert not bbot_calls
    ok = {"preset": "parameters", "mode": "loud", "allow_writes": True}
    assert call(client, "bbot_recon", {**base, **ok}).json()["ok"]


def test_the_command_keeps_to_what_was_allowed(monkeypatch):
    monkeypatch.delenv("AGENT_BBOT_INTERACTSH", raising=False)
    build = lambda preset, **k: bbot_recon.build_command(  # noqa: E731
        "bbot", ["example.com"], preset, "/o", "n", **k)
    active = build("web-basic", block_internal=True, avoid=["https://example.com/pay", "old.example.com"],
                   spider_depth=9, user_agent="Judah\n-x")
    assert "--strict-scope" in active and "interactsh_disable=true" in active
    denied = active[active.index("-b") + 1:]
    assert "10.0.0.0/8" in denied and "169.254.0.0/16" in denied and "old.example.com" in denied
    assert any(d.startswith("RE:") and "/pay" in d for d in denied)
    assert "web.spider_depth=4" in active and "Judah-x" in active
    assert "--strict-scope" not in build("web-basic", include_subdomains=True)
    assert "passive" in build("archived-urls")
    for bad in ("--config", "RE:.*", "ftp://example.com/x", "https://"):
        with pytest.raises(ValueError):
            build("web-basic", avoid=[bad])


def test_a_module_that_cannot_load_is_left_out_and_named(monkeypatch, tmp_path):
    """bbot stops before scanning, with exit code 0, when one module's
    dependency is missing (seen with 3.1.0)."""
    log = tmp_path / "log"
    fake = tmp_path / "bbot"
    fake.write_text(f"""#!/bin/sh
echo "$@" >> {log}
case " $* " in *" nuclei "*)
  echo "[ERRR] Error loading module nuclei: No module named 'x'." >&2; exit 0;;
esac
while [ "$1" != "-o" ]; do shift; done
mkdir -p "$2/s"
echo '{{"type": "URL", "host": "example.com", "data": "https://example.com/", "scope_distance": 0}}' > "$2/s/output.json"
""")
    fake.chmod(0o755)
    monkeypatch.setenv("AGENT_BBOT_PATH", str(fake))
    scan = lambda modules: asyncio.run(bbot_recon.run_bbot(  # noqa: E731
        ["example.com"], preset="", scope_hosts=["example.com"], modules=modules,
        checks={**bbot_recon.CHECKS, "": {}}))
    result = scan(["robots", "nuclei"])
    assert result["ok"] and result["failed_modules"] == ["nuclei"], result
    assert result["parsed"]["in_scope"] and len(log.read_text().splitlines()) == 2
    alone = scan(["nuclei"])
    assert alone["ok"] is False and alone["failed_modules"] == ["nuclei"]


def test_stored_keys_reach_a_passive_scan_only(monkeypatch, tmp_path):
    seen = tmp_path / "seen"
    fake = tmp_path / "bbot"
    fake.write_text(f"""#!/bin/sh
echo "$@" >> {seen}
find "$HOME" -name 'secrets.yml' -exec stat -c %a {{}} \\; -exec cat {{}} \\; >> {seen}
echo "key was k-very-secret" >&2
""")
    fake.chmod(0o755)
    monkeypatch.setenv("AGENT_BBOT_PATH", str(fake))
    monkeypatch.delenv("AGENT_BBOT_HOME", raising=False)
    service = next(iter(bbot_recon.KEY_OPTIONS))
    scan = lambda preset: asyncio.run(bbot_recon.run_bbot(  # noqa: E731
        ["example.com"], preset=preset, scope_hosts=["example.com"], checks=bbot_recon.CHECKS,
        api_keys={service: "k-very-secret"}))
    result = scan("subdomain-enum")
    command, mode, *rest = seen.read_text().splitlines()
    assert "k-very-secret" not in command + result["command"] + result["stderr_tail"]
    assert mode == "600" and "k-very-secret" in "".join(rest)
    seen.unlink()
    scan("web-basic")
    assert "k-very-secret" not in seen.read_text()


def test_new_event_kinds_are_typed():
    common = {"host": "example.com", "scope_distance": 0}
    events = bbot_recon.parse_events("\n".join(json.dumps(e) for e in [
        {**common, "type": "WEB_PARAMETER", "data_json": {
            "name": "debug", "type": "GETPARAM", "url": "https://example.com/"}},
        {**common, "type": "EMAIL_ADDRESS", "data": "ops@example.com"},
    ]))["in_scope"]
    assert (events[0]["parameter_name"], events[0]["parameter_type"]) == ("debug", "GETPARAM")
    assert events[1]["email"] == "ops@example.com"


def test_default_password_checks_need_the_org_setting_and_the_run_flag(client, bbot_calls, monkeypatch):  # noqa: F811
    from app.services import david_tools
    base = {"targets": ["example.com"], "scope": ["example.com"], "preset": "default-passwords",
            "mode": "loud", "rate_limit": 5, "allow_writes": True}
    allowed = {"v": False}
    monkeypatch.setattr(david_tools, "_password_checks_allowed", lambda org: allowed["v"])

    # The run must have been cleared for it (allow_password_checks) ...
    assert "not cleared" in call(client, "bbot_recon", base).json()["error"]
    # ... and even then, only if the organization allows it.
    withflag = {**base, "allow_password_checks": True}
    assert "turned off for this organization" in call(client, "bbot_recon", withflag).json()["error"]
    assert not bbot_calls
    allowed["v"] = True
    assert call(client, "bbot_recon", withflag).json()["ok"]
    (_targets, kwargs), = bbot_calls
    assert kwargs["preset"] == "default-passwords"
    # Naming a credential module directly is gated the same way.
    allowed["v"] = False
    mod = {"targets": ["example.com"], "scope": ["example.com"], "modules": ["legba"],
           "mode": "loud", "rate_limit": 5, "allow_writes": True, "allow_password_checks": True}
    assert "turned off" in call(client, "bbot_recon", mod).json()["error"]
