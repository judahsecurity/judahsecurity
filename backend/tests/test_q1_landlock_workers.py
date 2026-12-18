"""q1: Kubernetes workers run the configured Landlock mode, and stale workers are replaced.

Before q1 worker Pods were created without PROBE_LANDLOCK, so a worker always
ran best_effort: PROBE_LANDLOCK=required on the runner was silently not
enforced on Kubernetes. Workers also carried no record of their mode.
"""

import importlib.util
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
_DIR = ROOT / "backend" / "probe_sandbox"


def _load(name, alias):
    module = sys.modules.get(alias)
    if module is not None:
        return module
    spec = importlib.util.spec_from_file_location(alias, _DIR / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[alias] = module
    spec.loader.exec_module(module)
    return module


cb = _load("container_backend", "probe_container_backend")
kube = _load("kube_backend", "probe_kube_backend_t")


def _env(pod):
    return {e["name"]: e.get("value") for e in pod["spec"]["containers"][0]["env"]}


@pytest.mark.parametrize("mode", ["required", "best_effort", "off"])
def test_worker_pod_carries_landlock_env_and_label(monkeypatch, mode):
    monkeypatch.setenv("PROBE_LANDLOCK", mode)
    monkeypatch.setenv("PROBE_WORKER_IMAGE", "runner:1")
    settings = kube.KubeSettings()
    pod = kube.worker_pod(settings, "prowl-sbx-x-abcdef", "s-key", "t" * 32)
    assert _env(pod)["PROBE_LANDLOCK"] == mode
    assert pod["metadata"]["labels"][kube.L_LANDLOCK] == mode


def test_unknown_mode_fails_closed_to_required(monkeypatch):
    monkeypatch.setenv("PROBE_LANDLOCK", "sometimes")
    settings = kube.KubeSettings()
    pod = kube.worker_pod(settings, "prowl-sbx-x-abcdef", "s-key", "t" * 32)
    assert _env(pod)["PROBE_LANDLOCK"] == "required"
    spec = cb.worker_spec(cb.Settings(), "s-key", "t" * 32, kvm_check=lambda *a, **k: None)
    assert "PROBE_LANDLOCK=required" in spec["Env"]
    assert spec["Labels"][cb.LABEL_LANDLOCK] == "required"


class _Pool(cb.SessionContainers):
    """The shared pool logic with in-memory workers."""

    def __init__(self, settings):
        super().__init__(engine=None, settings=settings, http_post=lambda *a, **k: {"ok": True},
                         http_ready=lambda base: True)
        self.created, self.removed = [], []

    def _create(self, session_key):
        cid = f"w{len(self.created)}"
        self.created.append(cid)
        return cb.Worker(session_key, cid, "http://w", "t",
                         landlock=cb.landlock_mode(self.settings.landlock))

    def _remove(self, container_id):
        self.removed.append(container_id)

    def _labelled(self, session_key="", kind=""):
        return []


def test_worker_is_replaced_when_the_mode_changes():
    settings = cb.Settings()
    settings.landlock = "best_effort"
    pool = _Pool(settings)
    first = pool.ensure("s1")
    assert pool.ensure("s1") is first
    settings.landlock = "required"
    second = pool.ensure("s1")
    assert second is not first and second.landlock == "required"
    assert pool.removed == [first.container_id]


def test_busy_worker_with_stale_mode_is_not_used():
    settings = cb.Settings()
    settings.landlock = "best_effort"
    pool = _Pool(settings)
    worker = pool.ensure("s1")
    worker.busy = 1
    settings.landlock = "required"
    with pytest.raises(cb.DockerError, match="Landlock mode"):
        pool.ensure("s1")
    assert pool.removed == []


class _FakeAPI:
    def __init__(self):
        self.pods = {}

    def request(self, method, path, body=None):
        if method == "POST":
            name = body["metadata"]["name"]
            body["status"] = {"phase": "Running", "podIP": "10.0.0.9"}
            self.pods[name] = body
            return 201, body
        if method == "DELETE":
            name = path.split("?")[0].rsplit("/", 1)[1]
            return (200, self.pods.pop(name)) if name in self.pods else (404, {})
        if "labelSelector" in path:
            from urllib.parse import parse_qs, urlsplit

            selector = parse_qs(urlsplit(path).query)["labelSelector"][0]
            terms = [t.partition("=") for t in selector.split(",") if t]
            items = [p for p in self.pods.values()
                     if all(k in p["metadata"]["labels"] and (not eq or p["metadata"]["labels"][k] == v)
                            for k, eq, v in terms)]
            return 200, {"items": items}
        name = path.rsplit("/", 1)[1]
        return (200, self.pods[name]) if name in self.pods else (404, {})


def test_kube_reap_replaces_a_pod_labelled_with_another_mode(monkeypatch):
    monkeypatch.setenv("PROBE_WORKER_IMAGE", "runner:1")
    monkeypatch.setenv("PROBE_LANDLOCK", "required")
    settings = kube.KubeSettings()
    api = _FakeAPI()
    pods = kube.SessionPods(api, settings, http_ready=lambda base: True, sleep=lambda s: None)
    worker = pods.ensure("s1")
    assert api.pods[worker.container_id]["metadata"]["labels"][kube.L_LANDLOCK] == "required"
    assert pods.reap() == []
    # A Pod that does not say it runs the current mode (an older runner wrote
    # it without the label, or the label was changed) is replaced.
    api.pods[worker.container_id]["metadata"]["labels"][kube.L_LANDLOCK] = "best_effort"
    assert pods.reap() == ["s1"]
    assert worker.container_id not in api.pods


# -- a runtime that hides the Landlock syscalls (seccomp ENOSYS) ---------------

_ARCH = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}.get(platform.machine())

_CHILD = r"""
import ctypes, importlib.util, json, os, sys
ARCH = int(sys.argv[2])
# seccomp filter: landlock_create_ruleset/add_rule/restrict_self (444-446)
# return ENOSYS, everything else is allowed. What a runtime whose seccomp
# profile predates Landlock does.
LD_W_ABS, JEQ_K, JGE_K, JGT_K, RET_K = 0x20, 0x15, 0x35, 0x25, 0x06
ALLOW, ERRNO_ENOSYS = 0x7FFF0000, 0x00050000 | 38
class F(ctypes.Structure):
    _fields_ = [("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte), ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint)]
class P(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.POINTER(F))]
prog = [F(LD_W_ABS, 0, 0, 4), F(JEQ_K, 0, 4, ARCH), F(LD_W_ABS, 0, 0, 0),
        F(JGE_K, 0, 2, 444), F(JGT_K, 1, 0, 446), F(RET_K, 0, 0, ERRNO_ENOSYS), F(RET_K, 0, 0, ALLOW)]
arr = (F * len(prog))(*prog)
libc = ctypes.CDLL(None, use_errno=True)
assert libc.prctl(38, 1, 0, 0, 0) == 0  # no_new_privs
if libc.prctl(22, 2, ctypes.byref(P(len(prog), arr)), 0, 0) != 0:
    print(json.dumps({"skip": "seccomp unavailable"})); sys.exit(0)
spec = importlib.util.spec_from_file_location("ll", sys.argv[1])
ll = importlib.util.module_from_spec(spec); spec.loader.exec_module(ll)
import tempfile
d = tempfile.mkdtemp()
soft = ll.prepare([d], current_mode="best_effort")
hard = ll.prepare([d], current_mode="required")
os.environ["PROBE_LANDLOCK"] = "required"
print(json.dumps({"abi": ll.abi_version(), "soft": soft.report, "soft_refusal": soft.refusal,
                  "hard_refusal": hard.refusal, "hard_fd": hard.fd, "status": ll.status()["effective"]}))
"""


@pytest.mark.skipif(sys.platform != "linux" or _ARCH is None, reason="Linux x86_64/aarch64 only")
def test_runtime_that_blocks_landlock_syscalls(tmp_path):
    script = tmp_path / "child.py"
    script.write_text(_CHILD)
    out = subprocess.run([sys.executable, "-I", str(script), str(_DIR / "landlock.py"), str(_ARCH)],
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    result = json.loads(out.stdout.strip().splitlines()[-1])
    if result.get("skip"):
        pytest.skip(result["skip"])
    assert result["abi"] == 0
    # best_effort: runs with container isolation only and reports ABI 0.
    assert result["soft_refusal"] == "" and result["soft"]["abi"] == 0
    assert result["soft"]["applied"] is False
    # required: the job is refused.
    assert "required" in result["hard_refusal"] and result["hard_fd"] is None
    assert result["status"] == "refusing jobs"


# -- the chart ------------------------------------------------------------------

HELM = os.environ.get("HELM") or shutil.which("helm") or next(
    (str(p) for p in Path("/tmp").glob("claude-*/s/*/scratchpad/p15bin/bin/helm") if p.is_file()), None)
needs_helm = pytest.mark.skipif(not HELM, reason="helm binary not available (set HELM)")


def _render(*sets, files=("full.yaml",)):
    import yaml

    args = [HELM, "template", "rel", str(ROOT / "deploy" / "helm" / "prowl"), "-n", "prowl",
            "--kube-version", "1.31.0"]
    for f in files:
        args += ["-f", str(ROOT / "deploy" / "helm" / "test" / "values" / f)]
    for item in sets:
        args += ["--set", item]
    out = subprocess.run(args, capture_output=True, text=True, timeout=120)
    return out, ([d for d in yaml.safe_load_all(out.stdout) if d] if out.returncode == 0 else [])


@needs_helm
def test_chart_passes_the_mode_and_admission_pins_it(monkeypatch):
    out, docs = _render("sandbox.worker.landlock=required")
    assert out.returncode == 0, out.stderr
    runner = next(d for d in docs if d["kind"] == "Deployment"
                  and d["metadata"]["name"].endswith("-probe-runner"))
    env = {e["name"]: e.get("value") for e in runner["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert env["PROBE_LANDLOCK"] == "required"
    for k, v in env.items():
        if v is not None:
            monkeypatch.setenv(k, v)
    pod = kube.worker_pod(kube.KubeSettings(), "prowl-sbx-x-abcdef", "s-key", "t" * 32)
    assert _env(pod)["PROBE_LANDLOCK"] == "required"
    vap = next(d for d in docs if d["kind"] == "ValidatingAdmissionPolicy")
    rule = next(v["expression"] for v in vap["spec"]["validations"] if "landlock" in v["message"])
    assert "e.value == 'required'" in rule
    assert "labels['sandbox.prowl.io/landlock'] == 'required'" in rule
    env_rule = next(v["expression"] for v in vap["spec"]["validations"]
                    if "known env only" in v["message"])
    assert "'PROBE_LANDLOCK'" in env_rule


@needs_helm
def test_chart_refuses_an_unknown_mode():
    out, _ = _render("sandbox.worker.landlock=sometimes")
    assert out.returncode != 0 and "sandbox.worker.landlock" in out.stderr
