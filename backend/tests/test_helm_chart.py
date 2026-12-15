"""Helm chart (P15): render each value profile and check its properties.

Needs a helm binary (HELM env or PATH) for the render tests; the checker's
own negative tests always run. deploy/helm/test/check.sh adds lint,
determinism, kubeconform and refused inputs.
"""

import copy
import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "deploy" / "helm" / "prowl"
VALUES = ROOT / "deploy" / "helm" / "test" / "values"
HELM = os.environ.get("HELM") or shutil.which("helm")

_spec = importlib.util.spec_from_file_location("assert_rendered", ROOT / "deploy" / "helm" / "test" / "assert_rendered.py")
assert_rendered = importlib.util.module_from_spec(_spec)
sys.modules["assert_rendered"] = assert_rendered
_spec.loader.exec_module(assert_rendered)

needs_helm = pytest.mark.skipif(not HELM, reason="helm binary not available (set HELM)")


def _render(*files, kube="1.31.0"):
    import yaml

    args = [HELM, "template", "rel", str(CHART), "-n", "prowl", "--kube-version", kube]
    for f in files:
        args += ["-f", str(VALUES / f)]
    out = subprocess.run(args, capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    return [d for d in yaml.safe_load_all(out.stdout) if d]


@needs_helm
@pytest.mark.parametrize("profile", ["minimal", "full", "no-netpol", "public-ranges"])
def test_profile_renders_with_its_properties(profile):
    assert assert_rendered.check(profile, _render(f"{profile}.yaml")) == []


@needs_helm
def test_e2e_profile_renders():
    assert assert_rendered.check("e2e", _render("minimal.yaml", "e2e-k3s.yaml")) == []


@needs_helm
def test_worker_pod_matches_the_chart(tmp_path, monkeypatch):
    """The Pod kube_backend writes carries the labels the rendered policies
    select on, and the image the admission policy pins."""
    docs = _render("full.yaml")
    runner = next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"].endswith("-probe-runner"))
    env = {e["name"]: e.get("value") for e in runner["spec"]["template"]["spec"]["containers"][0]["env"]}
    for k, v in env.items():
        if v is not None:
            monkeypatch.setenv(k, v)
    spec = importlib.util.spec_from_file_location("probe_kube_backend_chart",
                                                  ROOT / "backend" / "probe_sandbox" / "kube_backend.py")
    kube = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(kube)
    s = kube.KubeSettings()
    pod = kube.worker_pod(s, "prowl-sbx-x-abcdef", "s-key", "t" * 32)
    workers = next(d for d in docs if d["kind"] == "NetworkPolicy" and d["metadata"]["name"].endswith("-sandbox-workers"))
    assert workers["metadata"]["namespace"] == pod["metadata"]["namespace"] == "prowl-sandbox"
    for k, v in workers["spec"]["podSelector"]["matchLabels"].items():
        assert pod["metadata"]["labels"][k] == v
    vap = next(d for d in docs if d["kind"] == "ValidatingAdmissionPolicy")
    image_rule = next(v["expression"] for v in vap["spec"]["validations"] if "workers run" in v["message"])
    assert f"c.image == '{pod['spec']['containers'][0]['image']}'" in image_rule
    owner_rule = next(v["expression"] for v in vap["spec"]["validations"] if "owner" in v["message"])
    assert f"== '{pod['metadata']['labels']['sandbox.prowl.io/owner']}'" in owner_rule
    assert pod["spec"]["runtimeClassName"] == "gvisor"
    assert pod["spec"]["nodeSelector"] == {"prowl.io/pool": "sandbox"}
    assert pod["spec"]["imagePullSecrets"] == [{"name": "regcred"}]


def _minimal_docs():
    """A tiny synthetic render that satisfies the checker."""
    def deploy(name, env, sa_token, sc, pod_sc, dns=None):
        spec = {"enableServiceLinks": False, "automountServiceAccountToken": sa_token,
                "securityContext": pod_sc,
                "containers": [{"name": "c", "env": env, "securityContext": sc,
                                "resources": {"limits": {"cpu": "1"}, "requests": {"cpu": "1"}}}]}
        if dns:
            spec["dnsPolicy"] = dns
        return {"kind": "Deployment", "metadata": {"name": name}, "spec": {"template": {"spec": spec}}}

    sc = {"allowPrivilegeEscalation": False, "privileged": False, "readOnlyRootFilesystem": True,
          "runAsNonRoot": True, "capabilities": {"drop": ["ALL"]}}
    pod_sc = {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}}
    sel = lambda c: {"podSelector": {"matchLabels": {"app.kubernetes.io/component": c}}}  # noqa: E731
    return [
        deploy("rel-prowl-probe-runner", [{"name": "PROBE_SANDBOX_BACKEND", "value": "kubernetes"}], True,
               dict(sc), pod_sc, dns="None"),
        deploy("rel-prowl-probe-egress", [{"name": "PROBE_PROXY_HOST",
                                           "valueFrom": {"fieldRef": {"fieldPath": "status.podIP"}}}],
               False, dict(sc), pod_sc),
        {"kind": "Role", "metadata": {"name": "r"}, "rules": [{"resources": ["pods"], "verbs": ["create", "get"]}]},
        {"kind": "NetworkPolicy", "metadata": {"name": "rel-prowl-sandbox-workers"},
         "spec": {"policyTypes": ["Ingress", "Egress"],
                  "ingress": [{"from": [sel("probe-runner")]}],
                  "egress": [{"to": [sel("probe-egress")], "ports": [{"protocol": "TCP", "port": 3128},
                                                                       {"protocol": "TCP", "port": 1080}]}]}},
        {"kind": "NetworkPolicy", "metadata": {"name": "rel-prowl-sandbox-mcp"}, "spec": {"policyTypes": ["Ingress", "Egress"]}},
        {"kind": "NetworkPolicy", "metadata": {"name": "rel-prowl-probe-runner"},
         "spec": {"egress": [{"to": [sel("probe-egress")]}]}},
    ]


def test_checker_accepts_the_baseline_and_flags_violations():
    base = _minimal_docs()
    assert assert_rendered.check("e2e", base) == []

    def broken(mutate):
        docs = copy.deepcopy(base)
        mutate(docs)
        return assert_rendered.check("e2e", docs)

    def add_cap(docs):
        docs[1]["spec"]["template"]["spec"]["containers"][0]["securityContext"]["capabilities"] = {"drop": []}
    assert any("drop ALL" in e for e in broken(add_cap))

    def exec_rbac(docs):
        docs[2]["rules"].append({"resources": ["pods/exec"], "verbs": ["create"]})
    assert any("exec" in e for e in broken(exec_rbac))

    def internet_worker(docs):
        docs[3]["spec"]["egress"].append({"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}], "ports": []})
    assert broken(internet_worker)

    def no_policy(docs):
        del docs[3]
    assert any("sandbox Pod NetworkPolicies" in e for e in broken(no_policy))

    def runner_internet(docs):
        docs[5]["spec"]["egress"].append({"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]})
    assert any("no internet" in e for e in broken(runner_internet))

    def hostpath(docs):
        docs[1]["spec"]["template"]["spec"]["volumes"] = [{"name": "x", "hostPath": {"path": "/"}}]
    assert any("hostPath" in e for e in broken(hostpath))


# --- f1 -----------------------------------------------------------------------

_cases_spec = importlib.util.spec_from_file_location(
    "admission_cases", ROOT / "deploy" / "helm" / "test" / "admission_cases.py")
admission_cases = importlib.util.module_from_spec(_cases_spec)
_cases_spec.loader.exec_module(admission_cases)


@needs_helm
def test_f1_admission_policy_and_cases():
    """The f1 rules are rendered, and the Pods kube_backend writes are the
    allow cases admission-live.sh sends to a real API server."""
    docs = _render("minimal.yaml", "host-mounts.yaml")
    vap = next(d for d in docs if d["kind"] == "ValidatingAdmissionPolicy")
    messages = " | ".join(v["message"] for v in vap["spec"]["validations"])
    for needle in ("pinned worker command", "nodeName, affinity", "tolerations", "RuntimeDefault seccomp",
                   "hostAliases", "no DNS", "caps", "read-only under /mnt/extra/", "allowed image"):
        assert needle in messages, needle
    expressions = " ".join(v["expression"] for v in vap["spec"]["validations"])
    assert "'/srv/prowl/wordlists', '/srv/prowl/corpus'" in expressions
    assert "quantity('2')" in expressions and "quantity('2048Mi')" in expressions
    assert "c.image.startsWith('ghcr.io/example/mcp-semgrep@sha256:')" in expressions
    namespace, cases = admission_cases.build(docs)
    assert namespace == "prowl-sbx"
    names = {f"{e}--{n}" for e, n, _p in cases}
    assert {"allow--worker", "allow--mcp", "deny--extra-bind-writable", "deny--command",
            "strip--host-users", "deny--mcp-tag-of-digest-repo"} <= names
    worker = next(p for e, n, p in cases if n == "worker")
    mounts = {m["mountPath"]: m for m in worker["spec"]["containers"][0]["volumeMounts"]}
    assert mounts["/mnt/extra/wordlists"]["readOnly"] is True and "/dev/kvm" in mounts
    runner = next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"].endswith("-probe-runner"))
    env = {e["name"]: e.get("value") for e in runner["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert env["PROBE_MCP_ALLOWED_IMAGES"] == "prowl-test-mcp-echo:latest,ghcr.io/example/mcp-semgrep@sha256:"
    assert env["PROBE_WORKER_EXTRA_BIND_ROOTS"] == "/srv/prowl"


@needs_helm
def test_f1_chart_refuses_mcp_without_allowlist_and_hostpath_binds_under_restricted():
    base = [HELM, "template", "rel", str(CHART), "-n", "prowl", "--kube-version", "1.31.0",
            "-f", str(VALUES / "minimal.yaml")]
    out = subprocess.run(base + ["--set", "sandbox.mcp.enabled=true"], capture_output=True, text=True, timeout=120)
    assert out.returncode != 0 and "needs sandbox.mcp.allowedImages" in out.stderr
    out = subprocess.run(base + ["--set", "sandbox.createNamespace=true", "--set", "sandbox.namespace=sbx",
                                 "--set", "sandbox.worker.extraBinds[0].hostPath=/srv/x",
                                 "--set", "sandbox.worker.extraBinds[0].mountPath=/mnt/extra/x",
                                 "--set", "sandbox.worker.extraBindRoots={/srv}"],
                         capture_output=True, text=True, timeout=120)
    assert out.returncode != 0 and "extraBinds mounts host directories" in out.stderr
