#!/usr/bin/env python3
"""Structural checks of a rendered prowl chart (helm template output).

    python3 assert_rendered.py <profile> <rendered.yaml>

Exits non-zero listing every violated property. Used by check.sh and by
backend/tests/test_helm_chart.py. Profiles: minimal, full, no-netpol,
public-ranges (deploy/helm/test/values/), e2e (e2e-k3s.yaml).
"""

from __future__ import annotations

import sys
from typing import Any, Dict, List

import yaml


def load(path: str) -> List[Dict[str, Any]]:
    with open(path, encoding="utf-8") as handle:
        return [d for d in yaml.safe_load_all(handle) if d]


def _by(docs, kind):
    return {d["metadata"]["name"]: d for d in docs if d["kind"] == kind}


def check(profile: str, docs: List[Dict[str, Any]]) -> List[str]:
    errors: List[str] = []

    def need(cond: bool, message: str) -> None:
        if not cond:
            errors.append(message)

    deployments = _by(docs, "Deployment")
    statefulsets = _by(docs, "StatefulSet")
    policies = _by(docs, "NetworkPolicy")
    runner = next((d for n, d in deployments.items() if n.endswith("-probe-runner")), None)
    egress = next((d for n, d in deployments.items() if n.endswith("-probe-egress")), None)
    need(runner is not None and egress is not None, "probe-runner and probe-egress are always installed")
    if runner is None or egress is None:
        return errors
    runner_env = {e["name"]: e.get("value") for e in runner["spec"]["template"]["spec"]["containers"][0]["env"]}
    kube = runner_env.get("PROBE_SANDBOX_BACKEND") == "kubernetes"

    # Every workload: no privilege escalation, ALL capabilities dropped,
    # RuntimeDefault seccomp, no host namespaces, Service links off.
    for name, d in {**deployments, **statefulsets}.items():
        spec = d["spec"]["template"]["spec"]
        need(spec.get("enableServiceLinks") is False, f"{name}: enableServiceLinks false")
        need(not any(spec.get(k) for k in ("hostNetwork", "hostPID", "hostIPC")), f"{name}: no host namespaces")
        need((spec.get("securityContext") or {}).get("seccompProfile") == {"type": "RuntimeDefault"},
             f"{name}: RuntimeDefault seccomp")
        token = spec.get("automountServiceAccountToken")
        if d is runner and kube:
            need(token is True, f"{name}: the dispatcher needs its token")
        else:
            need(token is False, f"{name}: no ServiceAccount token")
        for c in spec["containers"]:
            sc = c.get("securityContext") or {}
            need(sc.get("allowPrivilegeEscalation") is False, f"{name}/{c['name']}: allowPrivilegeEscalation false")
            need(sc.get("privileged") is False, f"{name}/{c['name']}: not privileged")
            need("ALL" in ((sc.get("capabilities") or {}).get("drop") or []), f"{name}/{c['name']}: drop ALL")
            need("limits" in (c.get("resources") or {}), f"{name}/{c['name']}: resource limits")
            need("requests" in (c.get("resources") or {}), f"{name}/{c['name']}: resource requests")
            for vol in spec.get("volumes") or []:
                need("hostPath" not in vol, f"{name}: no hostPath volumes")

    # Sandbox components are non-root (except the shared runner), read-only.
    for d in (runner, egress):
        spec = d["spec"]["template"]["spec"]
        sc = spec["containers"][0]["securityContext"]
        need(sc.get("readOnlyRootFilesystem") is True, f"{d['metadata']['name']}: read-only root")
        need(spec.get("dnsPolicy") == "None" or d is egress, "probe-runner: no cluster DNS")
    if kube:
        need(runner["spec"]["template"]["spec"]["securityContext"].get("runAsNonRoot") is True,
             "kubernetes backend: the dispatcher runs as non-root")
        need(runner["spec"]["template"]["spec"]["containers"][0]["securityContext"]["capabilities"]
             == {"drop": ["ALL"]}, "kubernetes backend: dispatcher holds no capabilities")
    egress_env = {e["name"]: e for e in egress["spec"]["template"]["spec"]["containers"][0]["env"]}
    need(egress_env["PROBE_PROXY_HOST"].get("valueFrom", {}).get("fieldRef", {}).get("fieldPath") == "status.podIP",
         "probe-egress advertises its Pod IP to jobs")

    # RBAC: the dispatcher may touch Pods only, never exec, secrets or others.
    roles = _by(docs, "Role")
    if kube:
        (role,) = roles.values()
        resources = sorted(r for rule in role["rules"] for r in rule["resources"])
        verbs = sorted({v for rule in role["rules"] for v in rule["verbs"]})
        need(set(resources) <= {"pods", "pods/attach"}, f"runner Role resources: {resources}")
        need("pods/exec" not in resources and "secrets" not in resources, "runner Role: no exec, no secrets")
        need(set(verbs) <= {"create", "get", "list", "delete"}, f"runner Role verbs: {verbs}")
        need(not _by(docs, "ClusterRole") and not _by(docs, "ClusterRoleBinding"), "no cluster-wide RBAC")
    else:
        need(not roles, "shared backend: no Role")

    # Sandbox policies: always with the kubernetes backend, whatever
    # networkPolicy.enabled says.
    workers = next((p for n, p in policies.items() if n.endswith("-sandbox-workers")), None)
    mcp = next((p for n, p in policies.items() if n.endswith("-sandbox-mcp")), None)
    runner_np = next((p for n, p in policies.items() if n.endswith("-probe-runner")), None)
    need(runner_np is not None, "probe-runner NetworkPolicy always present")
    if kube:
        need(workers is not None and mcp is not None, "sandbox Pod NetworkPolicies present")
        if workers:
            spec = workers["spec"]
            need(set(spec["policyTypes"]) == {"Ingress", "Egress"}, "sandbox workers: both directions")
            need(len(spec["egress"]) == 1, "sandbox workers: a single egress rule")
            rule = spec["egress"][0]
            need(all(p["podSelector"]["matchLabels"].get("app.kubernetes.io/component") == "probe-egress"
                     for p in rule["to"]), "sandbox workers reach only probe-egress")
            need({p["port"] for p in rule["ports"] if p["protocol"] == "TCP"} == {3128, 1080},
                 "sandbox workers: only the proxy ports")
            need(not any("ipBlock" in p for r in spec["egress"] for p in r["to"]), "sandbox workers: no ipBlock")
            ing = spec["ingress"][0]
            need(len(spec["ingress"]) == 1 and [p["podSelector"]["matchLabels"]["app.kubernetes.io/component"] for p in ing["from"]]
                 == ["probe-runner"], "sandbox workers accept only the dispatcher")
        if mcp:
            need("ingress" not in mcp["spec"] and "egress" not in mcp["spec"], "MCP Pods: deny all")
    if runner_np:
        targets = [p for r in runner_np["spec"]["egress"] for p in r.get("to") or []]
        need(not any("ipBlock" in p and p["ipBlock"]["cidr"] in ("0.0.0.0/0", "::/0") for p in targets),
             "probe-runner: no internet")
        comps = {p.get("podSelector", {}).get("matchLabels", {}).get("app.kubernetes.io/component")
                 for p in targets if "podSelector" in p}
        need(comps <= {"probe-egress", None}, f"probe-runner reaches only probe-egress/sandbox/API: {comps}")

    netpol = any(n.endswith("-default-deny") for n in policies)
    if profile == "no-netpol":
        need(not netpol, "no-netpol: no platform policies")
    elif profile != "e2e":
        need(netpol, f"{profile}: default deny present")
        egress_np = next(p for n, p in policies.items() if n.endswith("-probe-egress"))
        blocks = [p["ipBlock"] for r in egress_np["spec"]["egress"] for p in r.get("to") or [] if "ipBlock" in p]
        if profile == "public-ranges":
            need(blocks and all(b["cidr"] not in ("0.0.0.0/0", "::/0") for b in blocks),
                 "public-ranges: probe-egress only to the listed ranges")
        else:
            v4 = next(b for b in blocks if b["cidr"] == "0.0.0.0/0")
            for cidr in ("169.254.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"):
                need(cidr in v4.get("except", []), f"probe-egress internet rule excludes {cidr}")
        ingress_from = [p for r in egress_np["spec"]["ingress"] for p in r["from"]]
        relay = [r for r in egress_np["spec"]["ingress"] if any(p["port"] == 9000 for p in r["ports"])]
        need(len(relay) == 1 and relay[0]["from"][0]["podSelector"]["matchLabels"].get("prowl.io/relay-client")
             == "true", "relay port only for relay clients")
        need(ingress_from, "probe-egress ingress restricted")
        for db in ("postgres", "redis"):
            pol = next((p for n, p in policies.items() if n.endswith(f"-{db}")), None)
            if any(n.endswith(f"-{db}") for n in statefulsets):
                need(pol is not None, f"{db}: policy present")
                if pol:
                    sources = pol["spec"]["ingress"][0]["from"]
                    need(all(s["podSelector"]["matchLabels"].get("prowl.io/platform") == "true" for s in sources),
                         f"{db}: only backend/workers")
                    need("egress" not in pol["spec"], f"{db}: reaches nothing")
        # Backend never reaches the runner or the proxy ports.
        plat = next((p for n, p in policies.items() if n.endswith("-platform-egress")), None)
        if plat:
            for r in plat["spec"]["egress"]:
                for peer in r.get("to") or []:
                    comp = peer.get("podSelector", {}).get("matchLabels", {}).get("app.kubernetes.io/component")
                    need(comp != "probe-runner", "platform pods never reach probe-runner")
                    if comp == "probe-egress":
                        need([p["port"] for p in r["ports"]] == [9000], "platform pods reach only the relay")
    if profile == "full":
        need(any(d["kind"] == "ValidatingAdmissionPolicy" for d in docs), "full: admission policy")
        need(any(d["kind"] == "Ingress" for d in docs), "full: ingress")
        ns = _by(docs, "Namespace")
        need(any(n.get("metadata", {}).get("labels", {}).get("pod-security.kubernetes.io/enforce") == "restricted"
                 for n in ns.values()), "full: sandbox namespace enforces restricted")
        need(len(deployments) >= 9, "full: all workers rendered")
    if profile == "minimal":
        need(not any(n.endswith("-worker-scanner") for n in deployments), "minimal: no workers")
        need(_by(docs, "Secret"), "minimal: chart-created Secret")
    return errors


def main(argv: List[str]) -> int:
    if len(argv) != 3:
        print(__doc__)
        return 2
    errors = check(argv[1], load(argv[2]))
    for error in errors:
        print(f"FAIL [{argv[1]}]: {error}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
