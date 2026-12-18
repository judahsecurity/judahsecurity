"""q4: LLM call spans, the startup secret check, Docker architecture checks and CI image."""

import json
import os
import shutil
import struct
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.core.config import settings
from app.services.agent import llm_tracing, observability

ROOT = Path(__file__).resolve().parents[2]


# ------------------------------------------------------------- LLM spans


def _result(text="the answer", finish="end_turn", model="claude-x-2"):
    message = SimpleNamespace(
        content=text, type="ai",
        usage_metadata={"input_tokens": 120, "output_tokens": 30,
                        "input_token_details": {"cache_read": 100}},
        response_metadata={"stop_reason": finish, "model_name": model})
    return SimpleNamespace(generations=[SimpleNamespace(message=message)])


def _attrs(span):
    out = {}
    for a in span["attributes"]:
        value = a["value"]
        out[a["key"]] = (value.get("stringValue") or value.get("intValue") or value.get("boolValue")
                         or value.get("doubleValue")
                         or [v["stringValue"] for v in value.get("arrayValue", {}).get("values", [])])
    return out


MESSAGES = [SimpleNamespace(type="system", content="You are a tester. Authorization: Bearer " + "x" * 30),
            SimpleNamespace(type="human", content="secret prompt text")]


def test_span_has_genai_attributes_and_no_content_by_default():
    span = llm_tracing.build_span(
        tags={"session_id": "run-1", "task": "planner", "organization_id": 7},
        member={"model": "claude-x", "provider": "anthropic"}, messages=MESSAGES,
        result=_result(), error_class=None, latency_ms=1500, end_ns=10_000_000_000)
    attrs = _attrs(span)
    assert span["name"] == "chat claude-x" and span["kind"] == 3
    assert attrs["gen_ai.provider.name"] == "anthropic"
    assert attrs["gen_ai.request.model"] == "claude-x"
    assert attrs["gen_ai.response.model"] == "claude-x-2"
    assert attrs["gen_ai.usage.input_tokens"] == "120" and attrs["gen_ai.usage.output_tokens"] == "30"
    assert attrs["gen_ai.usage.cache_read.input_tokens"] == "100"
    assert attrs["gen_ai.response.finish_reasons"] == ["end_turn"]
    assert attrs["judah.llm.task"] == "planner" and attrs["session.id"] == "run-1"
    assert int(span["endTimeUnixNano"]) - int(span["startTimeUnixNano"]) == 1_500_000_000
    assert span["status"]["code"] == 1
    assert span["traceId"] == llm_tracing.trace_id_for("run-1")  # one trace per run
    dumped = json.dumps(span)
    assert "secret prompt text" not in dumped and "the answer" not in dumped and "tester" not in dumped


def test_span_content_only_when_enabled_and_redacted(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_OTEL_CAPTURE_CONTENT", True, raising=False)
    span = llm_tracing.build_span(tags={}, member={"model": "m", "provider": "openai"},
                                  messages=MESSAGES, result=_result(), error_class=None, latency_ms=5)
    attrs = _attrs(span)
    assert "secret prompt text" in attrs["gen_ai.input.messages"]
    assert "x" * 30 not in attrs["gen_ai.input.messages"]  # key-shaped text is redacted
    assert "the answer" in attrs["gen_ai.output.messages"]


def test_error_span():
    span = llm_tracing.build_span(tags={}, member={"model": "m", "provider": "mistral"}, messages=[],
                                  result=None, error_class="RateLimitError", latency_ms=10)
    attrs = _attrs(span)
    assert attrs["error.type"] == "RateLimitError" and span["status"]["code"] == 2
    assert attrs["gen_ai.provider.name"] == "mistral_ai"
    assert "gen_ai.usage.input_tokens" not in attrs


def test_spans_are_exported_only_with_an_endpoint(monkeypatch):
    sent = []
    monkeypatch.setattr(llm_tracing, "post_spans", lambda spans, **k: sent.extend(spans) or True)
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    monkeypatch.delenv("LANGFUSE_OTLP_ENDPOINT", raising=False)
    call = dict(tags={}, member={"model": "m"}, messages=[], result=_result(), error_class=None,
                latency_ms=1)
    assert llm_tracing.record_call(**call) is False
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector.test:4318")
    monkeypatch.setattr(settings, "AGENT_OTEL_LLM_SPANS", False, raising=False)
    assert llm_tracing.record_call(**call) is False
    monkeypatch.setattr(settings, "AGENT_OTEL_LLM_SPANS", True, raising=False)
    assert llm_tracing.record_call(**call) is True
    assert llm_tracing.flush(5)
    assert len(sent) == 1 and sent[0]["name"] == "chat m"


def test_report_call_emits_a_span_even_with_usage_logging_off(monkeypatch):
    from app.services.agent import llm_usage

    seen = []
    monkeypatch.setattr(llm_tracing, "record_call", lambda **k: seen.append(k) or True)
    monkeypatch.setattr(settings, "LLM_USAGE_LOG_ENABLED", False, raising=False)
    llm_usage.report_call(tags={}, member={"model": "m"}, messages=[], kwargs=None, result=None,
                          error=TimeoutError(), error_class=None, latency_ms=3)
    assert seen and seen[0]["error_class"] == "TimeoutError"


def test_replay_export_leaves_out_thoughts_unless_content_capture_is_on(monkeypatch):
    bodies = []

    class Resp:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(req, timeout):
        bodies.append(json.loads(req.data))
        return Resp()

    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector.test:4318")
    monkeypatch.setattr(observability.urllib.request, "urlopen", fake_urlopen)
    replay = {"steps": [{"tool_name": "execute_httpx", "thought": "private reasoning", "success": True}]}
    assert observability.export_otlp_replay(replay, service_name="s", session_id="r")
    assert "private reasoning" not in json.dumps(bodies[-1])
    monkeypatch.setattr(settings, "AGENT_OTEL_CAPTURE_CONTENT", True, raising=False)
    assert observability.export_otlp_replay(replay, service_name="s", session_id="r")
    assert "private reasoning" in json.dumps(bodies[-1])


def test_tracing_defaults():
    from app.core.config import Settings

    fields = Settings.model_fields
    assert fields["AGENT_OTEL_LLM_SPANS"].default is True
    assert fields["AGENT_OTEL_CAPTURE_CONTENT"].default is False
    assert fields["STARTUP_SECRET_CHECK"].default is True
    assert fields["STARTUP_SECRET_CHECK_STRICT"].default is False


# ------------------------------------------------------------- startup secret check


@pytest.fixture
def secret_db(monkeypatch):
    from sqlalchemy.orm import sessionmaker

    from cryptography.fernet import Fernet, MultiFernet
    from sqlalchemy import create_engine
    from sqlalchemy.pool import StaticPool

    from app.models import api_config
    from app.models.llm_profile import LLMProfile
    from app.services import rekey_service

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    LLMProfile.__table__.create(engine)
    current = Fernet(Fernet.generate_key())
    stranger = Fernet(Fernet.generate_key())
    factory = sessionmaker(bind=engine)
    with factory() as db:
        for i, cipher in ((1, current), (2, stranger), (3, stranger)):
            db.add(LLMProfile(id=i, organization_id=7, name=f"p{i}", provider_format="openai", model="m",
                              api_key_encrypted=cipher.encrypt(f"v{i}".encode()).decode()))
        db.commit()
    monkeypatch.setattr(rekey_service, "encrypted_columns",
                        lambda: {LLMProfile.__tablename__: ["api_key_encrypted"]})
    monkeypatch.setattr(api_config, "current_cipher", lambda: current)
    monkeypatch.setattr(api_config, "get_cipher", lambda: MultiFernet([current]))
    for name in ("rekey_pentest_auth", "rekey_session_credentials", "rekey_finding_replay"):
        monkeypatch.setattr(rekey_service, name, lambda db, report, state, **k: None)
    return factory


def test_startup_check_counts_unreadable_values_by_table(secret_db):
    from app.services import secret_startup_check as check

    with secret_db() as db:
        summary = check.run_check(db)
    assert summary["unreadable"] == 2 and summary["unreadable_by_table"] == {"llm_profiles": 2}
    assert summary["scanned"] == 3 and summary["ok"] is False
    dumped = json.dumps(summary)
    assert "v2" not in dumped and "id=" not in dumped  # counts only
    assert check.last_result()["unreadable"] == 2


@pytest.mark.asyncio
async def test_startup_check_strict_mode_fails_and_warn_mode_logs(secret_db, monkeypatch, caplog):
    from app.services import secret_startup_check as check

    import app.db.database as database

    monkeypatch.setattr(database, "SessionLocal", secret_db)
    summary = await check.run_on_startup(strict=False)
    assert summary["unreadable"] == 2
    assert any("cannot be read" in r.getMessage() for r in caplog.records)
    with pytest.raises(check.StartupSecretCheckFailed):
        await check.run_on_startup(strict=True)

    def broken():
        raise RuntimeError("db down")

    monkeypatch.setattr(check, "run_check", broken)
    assert await check.run_on_startup(strict=False) is None
    with pytest.raises(check.StartupSecretCheckFailed):
        await check.run_on_startup(strict=True)


def test_summarize_maps_targets_to_tables():
    from app.services.secret_startup_check import summarize

    report = {"targets": {"fernet_columns": {"llm_profiles.api_key_encrypted": {"scanned": 4, "unreadable": 1},
                                             "llm_profiles.headers_encrypted": {"scanned": 2, "unreadable": 1}},
                          "pentest_auth": {"_": {"scanned": 1, "unreadable": 1}},
                          "finding_replay": {"_": {"scanned": 5, "unreadable": 0}}},
              "totals": {"rekeyed": 3}, "errors": []}
    out = summarize(report)
    assert out["unreadable_by_table"] == {"llm_profiles": 2, "pentest_sessions": 1}
    assert out["scanned"] == 12 and out["on_previous_keys"] == 3


# ------------------------------------------------------------- Docker architecture checks

SCRIPT = ROOT / "backend" / "docker" / "check-binary-arch.sh"


def _elf(path: Path, machine: int, *, big_endian: bool = False) -> Path:
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = 2  # 64-bit
    header[5] = 2 if big_endian else 1
    header[18:20] = struct.pack(">H" if big_endian else "<H", machine)
    path.write_bytes(bytes(header))
    return path


def _run(*args, env=None):
    return subprocess.run(["sh", str(SCRIPT), *map(str, args)], capture_output=True, text=True,
                          env={**os.environ, **(env or {})}, timeout=30)


needs_sh = pytest.mark.skipif(shutil.which("sh") is None or shutil.which("od") is None,
                              reason="needs sh and od")


@needs_sh
def test_arch_check_accepts_matching_and_rejects_other_binaries(tmp_path):
    amd = _elf(tmp_path / "tool-amd64", 62)
    arm = _elf(tmp_path / "tool-arm64", 183)
    script = tmp_path / "run.sh"
    script.write_text("#!/bin/sh\necho hi\n")
    assert _run("--arch", "amd64", amd).returncode == 0
    out = _run("--arch", "amd64", amd, arm)
    assert out.returncode == 1 and "tool-arm64 is built for arm64, image is amd64" in out.stderr
    assert _run("--arch", "arm64", arm).returncode == 0
    # A directory: non-ELF scripts are skipped unless --require-elf.
    assert _run("--arch", "amd64", tmp_path).returncode == 1  # contains the arm64 file
    arm.unlink()
    ok = _run("--arch", "amd64", tmp_path)
    assert ok.returncode == 0 and "1 ELF file(s) match amd64" in ok.stdout
    assert _run("--arch", "amd64", "--require-elf", script).returncode == 1
    # TARGETARCH is the default architecture.
    assert _run(amd, env={"TARGETARCH": "arm64"}).returncode == 1
    assert _run(amd, env={"TARGETARCH": "amd64"}).returncode == 0


@needs_sh
def test_arch_check_usage_errors_and_big_endian(tmp_path):
    assert _run("--arch", "mips", tmp_path).returncode == 2
    assert _run("--arch", "amd64").returncode == 2
    assert _run("--arch", "amd64", tmp_path / "missing").returncode == 1
    s390 = _elf(tmp_path / "s390", 22, big_endian=True)
    assert _run("--arch", "s390x", s390).returncode == 0
    truncated = tmp_path / "short"
    truncated.write_bytes(b"\x7fELF\x02\x01")
    assert _run("--arch", "amd64", truncated).returncode == 1


def test_arch_check_copies_are_identical():
    assert SCRIPT.read_bytes() == (ROOT / "aegis-oracle" / "docker" / "check-binary-arch.sh").read_bytes()


def test_dockerfiles_do_not_fall_back_to_amd64():
    oracle = (ROOT / "aegis-oracle" / "Dockerfile").read_text()
    assert "GOARCH=amd64" not in oracle and "ARG TARGETARCH" in oracle
    assert "check-binary-arch" in oracle
    for rel in ("backend/Dockerfile", "backend/Dockerfile.scanner", "backend/probe_sandbox/Dockerfile"):
        text = (ROOT / rel).read_text()
        assert "check-binary-arch.sh" in text, rel
        assert "unsupported architecture" in text, rel
        # No "else <amd64 name>" fallback for an unknown architecture.
        for fallback in ('else PD_ARCH="amd64"', 'else ARCH_SUFFIX="amd64"', 'else KR_ARCH="amd64"',
                         'else GO_ARCH="amd64"', 'else FX_ARCH="x86_64"', 'else GL_ARCH="x64"',
                         'else DARCH="x86_64"', "*) FFUF_ARCH=amd64"):
            assert fallback not in text, (rel, fallback)
    assert "ARG TARGETARCH=amd64" not in (ROOT / "backend" / "Dockerfile").read_text()


def test_ci_postgres_uses_the_public_mirror():
    workflow = (ROOT / ".github" / "workflows" / "assessment-tests.yml").read_text()
    assert "image: public.ecr.aws/docker/library/postgres:15" in workflow
    assert "image: postgres:" not in workflow
