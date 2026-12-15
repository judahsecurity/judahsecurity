#!/usr/bin/env python3
"""Pods the sandbox admission policy must admit or refuse (f1).

    admission_cases.py RENDER.yaml OUTDIR

Reads the probe-runner Deployment's environment from a ``helm template``
render, builds the worker (and, when MCP Pods are enabled, the MCP) Pod
exactly as ``backend/probe_sandbox/kube_backend.py`` writes it, and writes one
JSON file per case to OUTDIR: ``allow--<name>.json`` must be admitted,
``deny--<name>.json`` refused (by the policy, or earlier by Pod Security),
``strip--<name>.json`` refused or admitted with the field removed (fields
behind a feature gate the API server drops when the gate is off: hostUsers,
procMount). ``admission-live.sh`` sends them to a real API
server (server-side dry run as the runner's ServiceAccount); the unit tests
only check that the cases are built. Prints the sandbox namespace.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import os
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple

import yaml

ROOT = Path(__file__).resolve().parents[3]
KUBE_BACKEND = ROOT / "backend" / "probe_sandbox" / "kube_backend.py"
DIGEST = "0" * 63 + "1"


def _kube_module():
    spec = importlib.util.spec_from_file_location("probe_kube_backend_cases", KUBE_BACKEND)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def runner_env(docs: List[Dict[str, Any]]) -> Dict[str, str]:
    runner = next(d for d in docs if d and d.get("kind") == "Deployment"
                  and d["metadata"]["name"].endswith("-probe-runner"))
    container = runner["spec"]["template"]["spec"]["containers"][0]
    return {e["name"]: e["value"] for e in container.get("env") or [] if "value" in e}


def build(docs: List[Dict[str, Any]]) -> Tuple[str, List[Tuple[str, str, Dict[str, Any]]]]:
    env = runner_env(docs)
    saved = dict(os.environ)
    try:
        for key in list(os.environ):
            if key.startswith("PROBE_") or key.startswith("KUBERNETES_"):
                del os.environ[key]
        os.environ.update(env)
        os.environ["PROBE_KUBE_API_URL"] = "https://kubernetes.default.svc"
        kube = _kube_module()
        settings = kube.KubeSettings()
        worker = kube.worker_pod(settings, "f1-worker", "s-f1-cases", "t" * 32)
        allowed = [i for i in env.get("PROBE_MCP_ALLOWED_IMAGES", "").split(",") if i]
        mcp = None
        if allowed:
            image = allowed[-1] + DIGEST if allowed[-1].endswith("@sha256:") else allowed[-1]
            mcp = kube.mcp_pod(settings, "f1-mcp", "s-f1-cases", {"name": "echo", "image": image,
                                                                 "command": ["serve", "--stdio"]})
    finally:
        os.environ.clear()
        os.environ.update(saved)
    namespace = worker["metadata"]["namespace"]
    cases: List[Tuple[str, str, Dict[str, Any]]] = []

    def case(expect: str, name: str, base: Dict[str, Any], mutate: Callable[[Dict[str, Any]], None]) -> None:
        pod = copy.deepcopy(base)
        pod["metadata"]["name"] = f"f1-{name}"[:63]
        mutate(pod)
        cases.append((expect, name, pod))

    spec = lambda p: p["spec"]  # noqa: E731
    c0 = lambda p: p["spec"]["containers"][0]  # noqa: E731

    case("allow", "worker", worker, lambda p: None)
    case("allow", "worker-default-tolerations", worker, lambda p: spec(p).setdefault("tolerations", []).extend([
        {"key": "node.kubernetes.io/not-ready", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 300},
        {"key": "node.kubernetes.io/unreachable", "operator": "Exists", "effect": "NoExecute",
         "tolerationSeconds": 300}]))
    case("deny", "node-name", worker, lambda p: spec(p).__setitem__("nodeName", "node-1"))
    case("deny", "affinity", worker, lambda p: spec(p).__setitem__("affinity", {"nodeAffinity": {
        "requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [{"matchExpressions": [
            {"key": "kubernetes.io/hostname", "operator": "In", "values": ["control-plane"]}]}]}}}))
    case("deny", "node-selector", worker, lambda p: spec(p).setdefault("nodeSelector", {}).__setitem__(
        "node-role.kubernetes.io/control-plane", ""))
    case("deny", "toleration", worker, lambda p: spec(p).setdefault("tolerations", []).append(
        {"key": "node-role.kubernetes.io/control-plane", "operator": "Exists", "effect": "NoSchedule"}))
    case("deny", "runtime-class", worker, lambda p: spec(p).__setitem__("runtimeClassName", "runc-unsafe"))
    case("deny", "scheduler", worker, lambda p: spec(p).__setitem__("schedulerName", "my-scheduler"))
    case("deny", "seccomp-unconfined", worker, lambda p: spec(p)["securityContext"].__setitem__(
        "seccompProfile", {"type": "Unconfined"}))
    case("deny", "container-seccomp-localhost", worker, lambda p: c0(p)["securityContext"].__setitem__(
        "seccompProfile", {"type": "Localhost", "localhostProfile": "profiles/allow-all.json"}))
    # Unmasked needs a user namespace (hostUsers false, itself allowed).
    case("strip", "proc-mount", worker, lambda p: (c0(p)["securityContext"].__setitem__("procMount", "Unmasked"),
                                                   spec(p).__setitem__("hostUsers", False)))
    case("deny", "sysctls", worker, lambda p: spec(p)["securityContext"].__setitem__(
        "sysctls", [{"name": "net.ipv4.ip_unprivileged_port_start", "value": "0"}]))
    case("deny", "host-aliases", worker, lambda p: spec(p).__setitem__(
        "hostAliases", [{"ip": "169.254.169.254", "hostnames": ["probe-egress"]}]))
    case("strip", "host-users", worker, lambda p: spec(p).__setitem__("hostUsers", True))
    case("deny", "pull-secret", worker, lambda p: spec(p).setdefault("imagePullSecrets", []).append(
        {"name": "someone-elses-registry"}))
    case("deny", "command", worker, lambda p: c0(p).__setitem__("command", ["sh", "-c", "sleep 1d"]))
    case("deny", "args", worker, lambda p: c0(p).__setitem__("args", ["--debug"]))
    case("deny", "env", worker, lambda p: c0(p)["env"].append({"name": "LD_PRELOAD", "value": "/tmp/x.so"}))
    case("deny", "dns-policy", worker, lambda p: (spec(p).__setitem__("dnsPolicy", "ClusterFirst"),
                                                  spec(p).pop("dnsConfig", None)))
    case("deny", "dns-nameserver", worker, lambda p: spec(p).__setitem__(
        "dnsConfig", {"nameservers": ["1.1.1.1"]}))
    case("deny", "cpu-cap", worker, lambda p: c0(p)["resources"]["limits"].__setitem__("cpu", "64"))
    case("deny", "memory-cap", worker, lambda p: c0(p)["resources"]["limits"].__setitem__("memory", "256Gi"))
    case("deny", "ephemeral-cap", worker, lambda p: c0(p)["resources"]["limits"].__setitem__(
        "ephemeral-storage", "500Gi"))
    case("deny", "no-ephemeral-limit", worker, lambda p: c0(p)["resources"]["limits"].pop("ephemeral-storage"))
    case("deny", "host-path", worker, lambda p: (
        spec(p)["volumes"].append({"name": "root", "hostPath": {"path": "/", "type": "Directory"}}),
        c0(p)["volumeMounts"].append({"name": "root", "mountPath": "/mnt/extra/root", "readOnly": True})))
    binds = [v for v in worker["spec"]["volumes"] if v["name"].startswith("extra-")]
    if binds:
        case("deny", "extra-bind-writable", worker, lambda p: next(
            m for m in c0(p)["volumeMounts"] if m["name"] == "extra-0").__setitem__("readOnly", False))
        case("deny", "extra-bind-subpath", worker, lambda p: next(
            m for m in c0(p)["volumeMounts"] if m["name"] == "extra-0").__setitem__("subPath", "nested"))
        case("deny", "extra-bind-elsewhere", worker, lambda p: next(
            m for m in c0(p)["volumeMounts"] if m["name"] == "extra-0").__setitem__("mountPath", "/app"))
        case("deny", "extra-bind-other-path", worker, lambda p: next(
            v for v in spec(p)["volumes"] if v["name"] == "extra-0")["hostPath"].__setitem__("path", "/srv"))
    if mcp is not None:
        case("allow", "mcp", mcp, lambda p: None)
        case("deny", "mcp-command", mcp, lambda p: c0(p).__setitem__("command", ["/bin/sh"]))
        case("deny", "mcp-image", mcp, lambda p: c0(p).__setitem__("image", "docker.io/library/busybox:latest"))
        case("deny", "mcp-host-path", mcp, lambda p: (
            spec(p)["volumes"].append({"name": "extra-0", "hostPath": {"path": "/srv/prowl/wordlists",
                                                                       "type": "Directory"}}),
            c0(p)["volumeMounts"].append({"name": "extra-0", "mountPath": "/mnt/extra/x", "readOnly": True})))
        if allowed[-1].endswith("@sha256:"):
            case("deny", "mcp-tag-of-digest-repo", mcp, lambda p: c0(p).__setitem__(
                "image", allowed[-1][:-len("@sha256:")] + ":latest"))
    return namespace, cases


def main(argv: List[str]) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    docs = [d for d in yaml.safe_load_all(open(argv[1], encoding="utf-8")) if d]
    namespace, cases = build(docs)
    out = Path(argv[2])
    out.mkdir(parents=True, exist_ok=True)
    for expect, name, pod in cases:
        (out / f"{expect}--{name}.json").write_text(json.dumps(pod, indent=1), encoding="utf-8")
    print(namespace)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
