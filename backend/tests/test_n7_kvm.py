"""T58: /dev/kvm passthrough for docker and kube sandbox workers."""

import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
_DIR = ROOT / "backend" / "probe_sandbox"


def _load(name: str, alias: str):
    spec = importlib.util.spec_from_file_location(alias, _DIR / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[alias] = module
    spec.loader.exec_module(module)
    return module


cb = _load("container_backend", "probe_container_backend")
kube = _load("kube_backend", "probe_kube_backend_kvm")


def _present(gid=108):
    return lambda path: (True, "", gid)


def _missing(path):
    return False, f"{path} is not present (FileNotFoundError)", None


def test_docker_worker_has_no_kvm_by_default(monkeypatch):
    monkeypatch.delenv("PROBE_WORKER_KVM", raising=False)
    spec = cb.worker_spec(cb.Settings(), "s-abc12345", "t" * 24, kvm_check=_present())
    host = spec["HostConfig"]
    assert "Devices" not in host and "GroupAdd" not in host
    assert "PROBE_WORKER_KVM=1" not in spec["Env"]


def test_docker_worker_maps_only_the_kvm_device(monkeypatch):
    monkeypatch.setenv("PROBE_WORKER_KVM", "1")
    monkeypatch.delenv("PROBE_WORKER_KVM_GID", raising=False)
    spec = cb.worker_spec(cb.Settings(), "s-abc12345", "t" * 24, kvm_check=_present(108))
    host = spec["HostConfig"]
    assert host["Devices"] == [{"PathOnHost": "/dev/kvm", "PathInContainer": "/dev/kvm",
                                "CgroupPermissions": "rwm"}]
    assert host["GroupAdd"] == ["108"]  # the device's own group
    # Everything else stays locked down.
    assert host["CapDrop"] == ["ALL"] and host["Privileged"] is False
    assert host["ReadonlyRootfs"] is True and "no-new-privileges" in host["SecurityOpt"]
    assert spec["User"] == "65534:65534"
    assert spec["Labels"]["prowl.kvm"] == "1"


def test_docker_explicit_gid_wins(monkeypatch):
    monkeypatch.setenv("PROBE_WORKER_KVM", "true")
    monkeypatch.setenv("PROBE_WORKER_KVM_GID", "993")
    spec = cb.worker_spec(cb.Settings(), "s-abc12345", "t" * 24, kvm_check=_present(108))
    assert spec["HostConfig"]["GroupAdd"] == ["993"]


def test_docker_refuses_when_device_missing(monkeypatch):
    monkeypatch.setenv("PROBE_WORKER_KVM", "1")
    with pytest.raises(cb.DockerError, match="refusing"):
        cb.worker_spec(cb.Settings(), "s-abc12345", "t" * 24, kvm_check=_missing)


def test_device_check_on_real_paths(tmp_path):
    ok, reason, _ = cb.kvm_device_check(str(tmp_path / "nope"))
    assert not ok and "not present" in reason
    regular = tmp_path / "file"
    regular.write_text("x")
    ok, reason, _ = cb.kvm_device_check(str(regular))
    assert not ok and "character device" in reason
    if os.path.exists("/dev/null"):
        ok, _, gid = cb.kvm_device_check("/dev/null")
        assert ok and isinstance(gid, int)


def test_dispatcher_does_not_create_a_worker_without_the_device(monkeypatch):
    monkeypatch.setenv("PROBE_WORKER_KVM", "1")
    monkeypatch.setenv("PROBE_WORKER_KVM_DEVICE", "/nonexistent/kvm")
    calls = []

    class Engine:
        def request(self, method, path, body=None, **_kw):
            calls.append((method, path))
            return 204, {}

    settings = cb.Settings()
    settings.image = "img:1"
    pool = cb.SessionContainers(Engine(), settings)
    with pytest.raises(cb.DockerError, match="not present"):
        pool._create("s-abc12345")
    assert not any(path.startswith("/containers/create") for _m, path in calls)


def _kube_settings(monkeypatch, **env):
    for key in ("PROBE_WORKER_KVM", "PROBE_WORKER_KVM_GID", "PROBE_KUBE_KVM_MODE", "PROBE_KUBE_KVM_RESOURCE"):
        monkeypatch.delenv(key, raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    s = kube.KubeSettings()
    s.image = "asm-probe-runner@sha256:abc"
    s.namespace = "prowl"
    return s


def test_kube_worker_without_kvm_is_unchanged(monkeypatch):
    pod = kube.worker_pod(_kube_settings(monkeypatch), "p", "s-abc12345", "t" * 24)
    spec = pod["spec"]
    assert all("emptyDir" in v for v in spec["volumes"])
    assert "supplementalGroups" not in spec["securityContext"]
    assert "sandbox.prowl.io/kvm" not in pod["metadata"]["labels"]


def test_kube_resource_mode(monkeypatch):
    s = _kube_settings(monkeypatch, PROBE_WORKER_KVM="1", PROBE_WORKER_KVM_GID="108")
    pod = kube.worker_pod(s, "p", "s-abc12345", "t" * 24)
    spec = pod["spec"]
    c = spec["containers"][0]
    assert c["resources"]["limits"]["devices.kubevirt.io/kvm"] == "1"
    assert c["resources"]["requests"]["devices.kubevirt.io/kvm"] == "1"
    assert all("emptyDir" in v for v in spec["volumes"])  # Pod Security restricted still holds
    assert spec["securityContext"]["supplementalGroups"] == [108]
    assert c["securityContext"]["capabilities"] == {"drop": ["ALL"]}
    assert pod["metadata"]["labels"]["sandbox.prowl.io/kvm"] == "1"
    assert {"name": "PROBE_WORKER_KVM", "value": "1"} in c["env"]


def test_kube_hostpath_mode(monkeypatch):
    s = _kube_settings(monkeypatch, PROBE_WORKER_KVM="1", PROBE_KUBE_KVM_MODE="hostpath")
    pod = kube.worker_pod(s, "p", "s-abc12345", "t" * 24)
    spec = pod["spec"]
    host = [v for v in spec["volumes"] if "hostPath" in v]
    assert host == [{"name": "kvm", "hostPath": {"path": "/dev/kvm", "type": "CharDevice"}}]
    assert {"name": "kvm", "mountPath": "/dev/kvm"} in spec["containers"][0]["volumeMounts"]
    assert "devices.kubevirt.io/kvm" not in spec["containers"][0]["resources"]["limits"]


def test_kube_bad_mode_and_resource_refused(monkeypatch):
    s = _kube_settings(monkeypatch, PROBE_WORKER_KVM="1", PROBE_KUBE_KVM_MODE="privileged")
    with pytest.raises(kube.KubeError):
        kube.worker_pod(s, "p", "s-abc12345", "t" * 24)
    s = _kube_settings(monkeypatch, PROBE_WORKER_KVM="1", PROBE_KUBE_KVM_RESOURCE="bad resource")
    with pytest.raises(kube.KubeError):
        kube.worker_pod(s, "p", "s-abc12345", "t" * 24)


def test_kube_mcp_pods_never_get_kvm(monkeypatch):
    s = _kube_settings(monkeypatch, PROBE_WORKER_KVM="1", PROBE_KUBE_KVM_MODE="hostpath")
    pod = kube.mcp_pod(s, "m", "s-abc12345", {"name": "x", "image": "img:1"})
    assert all("hostPath" not in v for v in pod["spec"].get("volumes", []))


HELM = os.environ.get("HELM") or shutil.which("helm")


@pytest.mark.skipif(not HELM, reason="helm binary not available (set HELM)")
def test_helm_values_render_kvm():
    base = [HELM, "template", "rel", str(ROOT / "deploy/helm/prowl"), "-n", "prowl",
            "--kube-version", "1.31.0", "-f", str(ROOT / "deploy/helm/test/values/minimal.yaml")]
    out = subprocess.run(base + ["--set", "sandbox.worker.kvm.enabled=true",
                                 "--set", "sandbox.worker.kvm.gid=108"],
                         capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    assert "PROBE_KUBE_KVM_MODE, value: \"resource\"" in out.stdout
    assert "PROBE_WORKER_KVM_GID, value: \"108\"" in out.stdout
    off = subprocess.run(base, capture_output=True, text=True, timeout=120)
    # The admission policy always lists the env name; the runner must not set it.
    assert "{name: PROBE_WORKER_KVM," not in off.stdout
    refused = subprocess.run(base + ["--set", "sandbox.worker.kvm.enabled=true",
                                     "--set", "sandbox.worker.kvm.mode=hostpath",
                                     "--set", "sandbox.createNamespace=true",
                                     "--set", "sandbox.namespace=sbx"],
                             capture_output=True, text=True, timeout=120)
    assert refused.returncode != 0 and "Pod Security restricted" in refused.stderr
    allowed = subprocess.run(base + ["--set", "sandbox.worker.kvm.enabled=true",
                                     "--set", "sandbox.worker.kvm.mode=hostpath",
                                     "--set", "sandbox.createNamespace=true",
                                     "--set", "sandbox.namespace=sbx",
                                     "--set", "sandbox.podSecurityStandard=privileged"],
                             capture_output=True, text=True, timeout=120)
    assert allowed.returncode == 0, allowed.stderr
    assert "v.hostPath.path == '/dev/kvm'" in allowed.stdout
