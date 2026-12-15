"""f1: MCP image allowlist, Kubernetes API transport rules, operator extra binds."""

import importlib.util
import os
import socket
import sys
from pathlib import Path

import pytest

_DIR = Path(__file__).resolve().parents[1] / "probe_sandbox"


def _load(name, alias):
    if alias in sys.modules:
        return sys.modules[alias]
    spec = importlib.util.spec_from_file_location(alias, _DIR / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[alias] = module
    spec.loader.exec_module(module)
    return module


cb = _load("container_backend", "probe_container_backend")
kube = _load("kube_backend", "probe_kube_backend_f1")

DIGEST = "sha256:" + "a" * 64


# -- MCP image allowlist (item 3) ---------------------------------------------------

def test_image_allowlist_parsing_and_matching():
    allow = cb.parse_image_allowlist(" mcp/echo:1, ghcr.io/org/semgrep@sha256: ,mcp/echo:1\nreg/x@" + DIGEST)
    assert allow == ["mcp/echo:1", "ghcr.io/org/semgrep@sha256:", "reg/x@" + DIGEST]
    assert cb.image_refusal("mcp/echo:1", allow) == ""
    assert cb.image_refusal("reg/x@" + DIGEST, allow) == ""
    assert cb.image_refusal("ghcr.io/org/semgrep@" + DIGEST, allow) == ""
    for refused in ("mcp/echo:2", "mcp/echo", "ghcr.io/org/semgrep:latest", "ghcr.io/org/semgrep@sha256:abc",
                    "ghcr.io/org/semgrep-evil@" + DIGEST, "reg/x@sha256:" + "b" * 64, ""):
        assert cb.image_refusal(refused, allow), refused
    assert "PROBE_MCP_ALLOWED_IMAGES" in cb.image_refusal("mcp/echo:1", [])


class _Engine:
    def __init__(self):
        self.calls = []

    def request(self, method, path, body=None, timeout=30.0):
        self.calls.append((method, path))
        return 404, {"message": "unexpected"}


def test_docker_backend_refuses_unlisted_mcp_images_before_touching_the_engine(monkeypatch):
    monkeypatch.delenv("PROBE_MCP_ALLOWED_IMAGES", raising=False)
    engine = _Engine()
    pool = cb.SessionContainers(engine, cb.Settings())
    with pytest.raises(cb.DockerError, match="no MCP image is allowed"):
        pool.start_mcp("s-key-00001", {"name": "echo", "image": "mcp/echo:1"})
    monkeypatch.setenv("PROBE_MCP_ALLOWED_IMAGES", "mcp/other:1")
    pool = cb.SessionContainers(engine, cb.Settings())
    with pytest.raises(cb.DockerError, match="not in PROBE_MCP_ALLOWED_IMAGES"):
        pool.start_mcp("s-key-00001", {"name": "echo", "image": "mcp/echo:1"})
    assert engine.calls == []
    assert pool.status()["mcp_allowed_images"] == ["mcp/other:1"]


def test_kube_backend_refuses_unlisted_mcp_images_before_calling_the_api(monkeypatch):
    monkeypatch.setenv("PROBE_MCP_ALLOWED_IMAGES", "mcp/other:1")
    engine = _Engine()
    settings = kube.KubeSettings()
    pool = kube.SessionPods(engine, settings)
    with pytest.raises(kube.KubeError, match="not in PROBE_MCP_ALLOWED_IMAGES"):
        pool.start_mcp("s-key-00001", {"name": "echo", "image": "mcp/echo:1"})
    assert engine.calls == []


def test_runner_reports_the_refusal(monkeypatch):
    monkeypatch.setenv("PROBE_RUNNER_TOKEN", "x" * 24)
    monkeypatch.setenv("PROBE_SANDBOX_BACKEND", "docker")
    monkeypatch.setenv("PROBE_WORKER_IMAGE", "img:1")
    monkeypatch.delenv("PROBE_MCP_ALLOWED_IMAGES", raising=False)
    runner = _load("runner", "probe_runner_f1")
    manager = runner.containers()
    monkeypatch.setattr(manager, "engine", _Engine())
    code, reply = runner.mcp_start("s-key-00001", {"name": "echo", "image": "mcp/echo:1"})
    assert code == 502 and "PROBE_MCP_ALLOWED_IMAGES" in reply["error"]


# -- Kubernetes API transport (item 4) -----------------------------------------------

def _kube_settings(monkeypatch, url, **env):
    for key in ("PROBE_KUBE_CA_FILE", "PROBE_KUBE_ALLOW_PLAIN_HTTP", "KUBERNETES_SERVICE_HOST"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("PROBE_KUBE_API_URL", url)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    return kube.KubeSettings()


def test_plain_http_api_needs_the_opt_in(monkeypatch):
    with pytest.raises(kube.KubeError, match="PROBE_KUBE_ALLOW_PLAIN_HTTP"):
        kube.KubeAPI(_kube_settings(monkeypatch, "http://10.0.0.1:8080"))
    api = kube.KubeAPI(_kube_settings(monkeypatch, "http://10.0.0.1:8080", PROBE_KUBE_ALLOW_PLAIN_HTTP="1"))
    assert api.scheme == "http"
    with pytest.raises(kube.KubeError, match="https"):
        kube.KubeAPI(_kube_settings(monkeypatch, "ftp://10.0.0.1"))


def test_missing_ca_file_fails_instead_of_using_system_trust(monkeypatch, tmp_path):
    with pytest.raises(kube.KubeError, match="does not exist"):
        kube.KubeAPI(_kube_settings(monkeypatch, "https://10.0.0.1:6443",
                                    PROBE_KUBE_CA_FILE=str(tmp_path / "missing.crt")))
    # The in-cluster default path missing (not in a Pod) is refused too.
    settings = _kube_settings(monkeypatch, "https://10.0.0.1:6443")
    settings.ca_file = str(tmp_path / "nope" / "ca.crt")
    with pytest.raises(kube.KubeError, match="no cluster CA"):
        kube.KubeAPI(settings)


def test_existing_ca_file_is_the_only_trust_anchor(monkeypatch, tmp_path):
    import ssl

    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "f1 test CA")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    path = tmp_path / "ca.crt"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    api = kube.KubeAPI(_kube_settings(monkeypatch, "https://10.0.0.1:6443", PROBE_KUBE_CA_FILE=str(path)))
    assert isinstance(api._ctx, ssl.SSLContext)
    assert api._ctx.verify_mode == ssl.CERT_REQUIRED and api._ctx.check_hostname
    assert [c["subject"] for c in api._ctx.get_ca_certs()] == [((("commonName", "f1 test CA"),),)]


# -- operator extra binds (item 7) --------------------------------------------------

@pytest.fixture
def roots(tmp_path):
    allowed = tmp_path / "allowed"
    (allowed / "wordlists").mkdir(parents=True)
    (allowed / "wordlists" / "a.txt").write_text("x")
    (allowed / "corpus").mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret").write_text("s")
    return allowed, outside


def test_extra_binds_are_read_only_and_under_the_roots(roots):
    allowed, outside = roots
    raw = f"{allowed}/wordlists:/mnt/extra/wordlists,{allowed}/corpus:/mnt/extra/corpus:ro"
    binds, problems = cb.resolve_extra_binds(raw, str(allowed))
    assert problems == []
    assert binds == [(f"{allowed}/wordlists", "/mnt/extra/wordlists"), (f"{allowed}/corpus", "/mnt/extra/corpus")]


@pytest.mark.parametrize("entry, why", [
    ("{a}/wordlists:/mnt/extra/w:rw", "read-only"),
    ("{a}/wordlists:/opt/wordlists", "/mnt/extra"),
    ("{a}/wordlists:/mnt/extra", "/mnt/extra"),
    ("{o}/secret:/mnt/extra/s", "outside"),
    ("{a}/../outside:/mnt/extra/s", "'..'"),
    ("relative:/mnt/extra/s", "absolute"),
    ("{a}/missing:/mnt/extra/m", "not visible"),
    ("{a}/link:/mnt/extra/l", "symlink escape"),
    ("{a}/sockdir:/mnt/extra/s", "socket"),
    ("{a}/wordlists", "HOST:CONTAINER"),
])
def test_extra_binds_refusals(roots, entry, why):
    allowed, outside = roots
    os.symlink(outside, allowed / "link")
    (allowed / "sockdir").mkdir()
    sock = socket.socket(socket.AF_UNIX)
    try:
        sock.bind(str(allowed / "sockdir" / "docker.sock"))
        binds, problems = cb.resolve_extra_binds(entry.format(a=allowed, o=outside), str(allowed))
    finally:
        sock.close()
    assert binds == [] and len(problems) == 1 and why in problems[0], problems


def test_extra_binds_refuse_system_trees_and_empty_roots(roots):
    allowed, _ = roots
    for host in ("/proc", "/sys/kernel", "/dev", "/var/run/docker.sock", "/etc", "/"):
        binds, problems = cb.resolve_extra_binds(f"{host}:/mnt/extra/x", "/proc,/sys,/dev,/var,/etc", resolve=False)
        assert binds == [] and problems, host
    binds, problems = cb.resolve_extra_binds(f"{allowed}/wordlists:/mnt/extra/w", "")
    assert binds == [] and "EXTRA_BIND_ROOTS is empty" in problems[0]
    # Root "/" is never accepted as a root.
    binds, problems = cb.resolve_extra_binds(f"{allowed}/wordlists:/mnt/extra/w", "/")
    assert binds == [] and problems


def test_extra_binds_drop_overlapping_targets(roots):
    allowed, _ = roots
    raw = (f"{allowed}/wordlists:/mnt/extra/a,{allowed}/corpus:/mnt/extra/a/b,"
           f"{allowed}/corpus:/mnt/extra/c")
    binds, problems = cb.resolve_extra_binds(raw, str(allowed))
    assert [t for _h, t in binds] == ["/mnt/extra/a", "/mnt/extra/c"]
    assert len(problems) == 1 and "overlaps" in problems[0]


def test_docker_worker_gets_read_only_binds(roots, monkeypatch):
    allowed, outside = roots
    monkeypatch.setenv("PROBE_WORKER_IMAGE", "img:1")
    monkeypatch.setenv("PROBE_WORKER_EXTRA_BINDS",
                       f"{allowed}/wordlists:/mnt/extra/wordlists,{outside}/secret:/mnt/extra/s")
    monkeypatch.setenv("PROBE_WORKER_EXTRA_BIND_ROOTS", str(allowed))
    settings = cb.Settings()
    spec = cb.worker_spec(settings, "s-key", "t" * 32)
    assert spec["HostConfig"]["Binds"] == [f"{allowed}/wordlists:/mnt/extra/wordlists:ro"]
    assert spec["HostConfig"]["ReadonlyRootfs"] is True
    assert len(settings.extra_bind_problems) == 1
    # No extra binds configured: no Binds key at all; MCP containers never get them.
    monkeypatch.delenv("PROBE_WORKER_EXTRA_BINDS")
    assert "Binds" not in cb.worker_spec(cb.Settings(), "s-key", "t" * 32)["HostConfig"]
    assert "Binds" not in cb.mcp_spec(settings, "s-key", {"name": "x", "image": "i"})["HostConfig"]


def test_kube_worker_gets_read_only_hostpath_directories(monkeypatch):
    monkeypatch.setenv("PROBE_WORKER_EXTRA_BINDS", "/srv/prowl/wordlists:/mnt/extra/wordlists,/etc:/mnt/extra/etc")
    monkeypatch.setenv("PROBE_WORKER_EXTRA_BIND_ROOTS", "/srv/prowl,/etc")
    settings = kube.KubeSettings()
    settings.image = "img:1"
    pod = kube.worker_pod(settings, "prowl-sbx-x", "s-key", "t" * 32)
    volumes = {v["name"]: v for v in pod["spec"]["volumes"]}
    assert volumes["extra-0"]["hostPath"] == {"path": "/srv/prowl/wordlists", "type": "Directory"}
    mounts = pod["spec"]["containers"][0]["volumeMounts"]
    assert {"name": "extra-0", "mountPath": "/mnt/extra/wordlists", "readOnly": True} in mounts
    assert len([v for v in volumes.values() if "hostPath" in v]) == 1
    assert any("/etc" in p for p in settings.extra_bind_problems)
    mcp = kube.mcp_pod(settings, "m", "s-key", {"name": "x", "image": "i"})
    assert all("hostPath" not in v for v in mcp["spec"]["volumes"])
