#!/usr/bin/env bash
# Live end-to-end test of the chart and the kubernetes sandbox backend on a
# single-node k3s running in Docker (k3s enforces NetworkPolicy with its
# embedded kube-router controller; kind's default CNI would not).
#
# Needs: docker, helm, kubectl, a k3s binary and its airgap image tarball
# (both from the k3s GitHub release: no registry pulls), and these local
# images (docs/parity/p14a-containers.md shows how to build them):
#   asm-probe-runner:p15 / asm-probe-egress:p15   (backend/probe_sandbox/Dockerfile,
#                                                  PROBE_TOOLBOX=minimal is enough)
#   prowl-test-mcp-echo:latest                    (backend/tests/fixtures/mcp_stdio_echo)
#   python:3.11-slim                              (node base and lab targets)
#
#   K3S_BIN=/path/k3s K3S_IMAGES=/path/k3s-airgap-images-amd64.tar.zst \
#     deploy/helm/test/e2e-k3s.sh
#
# Host quirks (both seen on the VM this was written on, both off by default):
#   RUNC_BINARY=/path/runc   replace the runc bundled with k3s (k3s 1.31's
#                            runc 1.2 could not start containers on kernel 6.18)
#   RESTRICT_OOM=1           containerd restrict_oom_score_adj (the VM refuses
#                            negative oom_score_adj even to root)
# KEEP=1 leaves the cluster, release and lab containers up. REUSE=1 uses a
# running node container of the same name.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
CHART=$(cd "$HERE/../prowl" && pwd)
NODE=${NODE:-prowl-k3s-e2e}
API_PORT=${API_PORT:-16443}
NS=${NS:-prowl}
REL=${REL:-rel}
HELM=${HELM:-helm}
KUBECTL=${KUBECTL:-kubectl}
NODE_IMAGE=${NODE_IMAGE:-python:3.11-slim}
RUNNER_IMAGE=${RUNNER_IMAGE:-asm-probe-runner:p15}
EGRESS_IMAGE=${EGRESS_IMAGE:-asm-probe-egress:p15}
MCP_IMAGE=${MCP_IMAGE:-prowl-test-mcp-echo:latest}
LAB_IMAGE=${LAB_IMAGE:-python:3.11-slim}
OUT=${OUT:-$(mktemp -d)}
mkdir -p "$OUT"
export KUBECONFIG=$OUT/kubeconfig
FULL=$REL-prowl
failed=0
started_node=0

log() { echo "== $*"; }
ok() { echo "ok   $*"; }
bad() { echo "FAIL $*"; failed=$((failed + 1)); }
expect() { # expect <description> <actual> <wanted regex>
	if [[ "$2" =~ $3 ]]; then ok "$1 ($2)"; else bad "$1: got '$2', want /$3/"; fi
}
k() { "$KUBECTL" -n "$NS" "$@"; }
wait_until() { # wait_until <seconds> <description> <command...>
	local deadline=$((SECONDS + $1)) what=$2
	shift 2
	until "$@" >/dev/null 2>&1; do
		if [ $SECONDS -gt $deadline ]; then
			bad "timed out: $what"
			return 1
		fi
		sleep 2
	done
}

cleanup() {
	if [ "${KEEP:-0}" = 1 ]; then
		echo "KEEP=1: cluster '$NODE' and release left running (KUBECONFIG=$KUBECONFIG)"
		return
	fi
	docker rm -f prowl-e2e-lab prowl-e2e-other >/dev/null 2>&1 || true
	if [ "$started_node" = 1 ]; then
		docker rm -f "$NODE" >/dev/null 2>&1 || true
		docker volume rm "$NODE-data" >/dev/null 2>&1 || true
	else
		"$HELM" uninstall "$REL" -n "$NS" >/dev/null 2>&1 || true
		k delete pod e2e-client --ignore-not-found >/dev/null 2>&1 || true
	fi
}
trap cleanup EXIT

node_exec() { docker exec "$NODE" "$@"; }

start_node() {
	if [ "${REUSE:-0}" = 1 ] && docker inspect "$NODE" >/dev/null 2>&1; then
		log "reusing node container $NODE"
	else
		: "${K3S_BIN:?K3S_BIN (k3s binary) is required}"
		: "${K3S_IMAGES:?K3S_IMAGES (k3s airgap image tarball) is required}"
		docker rm -f "$NODE" >/dev/null 2>&1 || true
		docker volume rm "$NODE-data" >/dev/null 2>&1 || true
		local images
		images=$(mktemp -d)
		cp "$K3S_IMAGES" "$images/"
		log "starting k3s in container $NODE"
		# /var/lib/rancher/k3s on a volume: overlayfs cannot nest on overlayfs.
		docker run -d --name "$NODE" --privileged --cgroupns=host --tmpfs /run --tmpfs /var/run \
			-v "$NODE-data:/var/lib/rancher/k3s" -v "$K3S_BIN:/usr/local/bin/k3s:ro" \
			-v "$images:/var/lib/rancher/k3s/agent/images:ro" -v /lib/modules:/lib/modules:ro \
			-p "127.0.0.1:$API_PORT:6443" "$NODE_IMAGE" \
			/usr/local/bin/k3s server --disable=traefik --disable=metrics-server \
			--write-kubeconfig-mode=644 --tls-san=127.0.0.1 >/dev/null
		started_node=1
		wait_until 120 "k3s data dir" node_exec sh -c 'ls -d /var/lib/rancher/k3s/data/*/bin/runc'
		local restart=0
		if [ -n "${RUNC_BINARY:-}" ]; then
			local bin
			bin=$(node_exec sh -c 'ls -d /var/lib/rancher/k3s/data/*/bin | grep -v current | head -1')
			docker cp "$RUNC_BINARY" "$NODE:$bin/runc"
			restart=1
		fi
		if [ "${RESTRICT_OOM:-0}" = 1 ]; then
			wait_until 120 "containerd config" node_exec test -f /var/lib/rancher/k3s/agent/etc/containerd/config.toml
			node_exec sh -c 'c=/var/lib/rancher/k3s/agent/etc/containerd; sed "/^# File generated/d; s/^  enable_selinux = false/  enable_selinux = false\n  restrict_oom_score_adj = true/" $c/config.toml > $c/config.toml.tmpl'
			restart=1
		fi
		[ "$restart" = 0 ] || docker restart "$NODE" >/dev/null
	fi
	wait_until 120 "kubeconfig" node_exec test -f /etc/rancher/k3s/k3s.yaml
	node_exec cat /etc/rancher/k3s/k3s.yaml | sed "s#https://127.0.0.1:6443#https://127.0.0.1:$API_PORT#" >"$KUBECONFIG"
	wait_until 180 "node Ready" sh -c "'$KUBECTL' get nodes | grep -q ' Ready'"
	wait_until 180 "coredns" sh -c "'$KUBECTL' -n kube-system get pods -l k8s-app=kube-dns | grep -q '1/1'"
	ok "k3s $("$KUBECTL" version -o json | python3 -c 'import json,sys; print(json.load(sys.stdin)["serverVersion"]["gitVersion"])')"
}

import_images() {
	log "importing local images into the node"
	for img in "$RUNNER_IMAGE" "$EGRESS_IMAGE" "$MCP_IMAGE"; do
		docker save "$img" -o "$OUT/img.tar"
		docker cp "$OUT/img.tar" "$NODE:/tmp/img.tar"
		node_exec k3s ctr -n k8s.io images import /tmp/img.tar >/dev/null
		node_exec rm -f /tmp/img.tar
		ok "imported $img"
	done
	rm -f "$OUT/img.tar"
}

start_node
import_images

log "lab targets (outside the cluster, on the Docker bridge)"
docker rm -f prowl-e2e-lab prowl-e2e-other >/dev/null 2>&1 || true
for name in prowl-e2e-lab prowl-e2e-other; do
	docker run -d --name "$name" "$LAB_IMAGE" python -m http.server 8080 >/dev/null
done
LAB_IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' prowl-e2e-lab)
OTHER_IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' prowl-e2e-other)
API_ENDPOINT=$("$KUBECTL" get endpoints kubernetes -o jsonpath='{.subsets[0].addresses[0].ip}')
API_SVC=$("$KUBECTL" get svc kubernetes -o jsonpath='{.spec.clusterIP}')
echo "lab $LAB_IP, out of scope $OTHER_IP, API server $API_ENDPOINT (service $API_SVC)"

log "helm install (minimal + e2e-k3s)"
"$HELM" upgrade --install "$REL" "$CHART" -n "$NS" --create-namespace \
	-f "$HERE/values/minimal.yaml" -f "$HERE/values/e2e-k3s.yaml" \
	--set "networkPolicy.apiServerCIDRs={$API_ENDPOINT/32}" --set "sandbox.mcp.allowedImages={$MCP_IMAGE}" \
	--wait --timeout 5m >"$OUT/helm.log"
ok "release installed: $(k get deploy -o name | tr '\n' ' ')"

log "relay client Pod"
k apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: e2e-client
  labels: {prowl.io/relay-client: "true", app.kubernetes.io/instance: $REL}
spec:
  automountServiceAccountToken: false
  securityContext: {runAsNonRoot: true, runAsUser: 65534, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: client
      image: $RUNNER_IMAGE
      imagePullPolicy: Never
      command: [python, -c, "import time; time.sleep(86400)"]
      env:
        - {name: RELAY_URL, value: "http://$FULL-probe-egress:9000"}
        - name: RELAY_TOKEN
          valueFrom: {secretKeyRef: {name: $FULL-secrets, key: AGENT_PROBE_RUNNER_TOKEN}}
      securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
EOF
k wait --for=condition=Ready pod/e2e-client --timeout=120s >/dev/null
driver() { k exec -i e2e-client -- python -I - "$@" <"$HERE/e2e_driver.py"; }
field() { python3 -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {}, {"d": d}))' "$1"; }
kv() { grep -m1 "^$1=" <<<"$2" | cut -d= -f2-; }
workers() { k get pods -l "sandbox.prowl.io/kind=worker" -o name "$@"; }

log "sandbox job in a per-session worker Pod"
SESSION=s-e2e-session-a
out=$(driver job "$SESSION" "$LAB_IP" "$OTHER_IP" "$API_SVC")
echo "$out" >"$OUT/job-a.json"
expect "job ok" "$(field 'd.get("ok")' <<<"$out")" '^True$'
expect "ran on the kubernetes backend" "$(field 'd.get("sandbox_backend")' <<<"$out")" '^kubernetes$'
stdout=$(field 'd.get("stdout","")' <<<"$out")
echo "$stdout" | sed 's/^/     job: /'
expect "job uid" "$(kv uid "$stdout")" '^65534$'
expect "no effective capabilities" "$(kv CapEff "$stdout")" '^0+$'
expect "no bounding capabilities" "$(kv CapBnd "$stdout")" '^0+$'
expect "no_new_privs" "$(kv NoNewPrivs "$stdout")" '^1$'
expect "seccomp filter" "$(kv Seccomp "$stdout")" '^2$'
expect "read-only root filesystem" "$(kv rootfs "$stdout")" 'OSError|PermissionError'
expect "no ServiceAccount token in the Pod" "$(kv serviceaccount "$stdout")" '^False$'
expect "worker token not in any environment" "$(kv token_in_environ "$stdout")" '^none$'
expect "in-scope target through probe-egress" "$(kv proxied_in_scope "$stdout")" '^200$'
expect "out-of-scope target refused by probe-egress" "$(kv proxied_out_of_scope "$stdout")" '^403$'
expect "cluster address unreachable even in scope (egress NetworkPolicy)" "$(kv proxied_cluster_ip "$stdout")" '^(502|503|504|URLError|RemoteDisconnected|TimeoutError)$'
expect "direct connection to the lab target blocked" "$(kv direct_lab "$stdout")" 'Timeout|timeout|Refused|Unreachable|OSError'
expect "direct connection to the API server blocked" "$(kv direct_api "$stdout")" 'Timeout|timeout|Refused|Unreachable|OSError'
expect "direct internet blocked" "$(kv direct_internet "$stdout")" 'Timeout|timeout|Refused|Unreachable|OSError'
expect "no DNS in the sandbox" "$(kv dns "$stdout")" 'gaierror|OSError'

# Control: a Pod without the sandbox labels does reach the lab target
# directly, so the refusals above are the NetworkPolicy, not the network.
control=$(k exec e2e-client -- python -I -c "import socket; s=socket.create_connection(('$LAB_IP', 8080), timeout=5); print('connected')" 2>&1 || true)
expect "control: unlabelled Pod connects to the lab target" "$control" '^connected$'

POD=$(workers -l "sandbox.prowl.io/session=$(printf %s "$SESSION" | sha256sum | cut -c1-24)" | head -1)
expect "one worker Pod for the session" "$POD" '^pod/prowl-sbx-s-e2e-session-a-'
driver job "$SESSION" "$LAB_IP" "$OTHER_IP" "$API_SVC" >/dev/null
expect "second job reuses it" "$(workers | wc -l | tr -d ' ')" '^1$'

log "worker Pod spec (kubectl)"
k get "$POD" -o json >"$OUT/worker-pod.json"
python3 - "$OUT/worker-pod.json" <<'EOF' | while read -r line; do case $line in OK*) echo "ok   ${line#OK }" ;; *) echo "FAIL $line"; echo x >>"$OUT/.fail" ;; esac; done
import json, sys
pod = json.load(open(sys.argv[1]))
spec = pod["spec"]; c = spec["containers"][0]; sc = c["securityContext"]; psc = spec["securityContext"]
env = {e["name"]: e.get("value") for e in c.get("env", [])}
checks = {
    "runAsNonRoot, uid 65534": psc.get("runAsNonRoot") is True and psc.get("runAsUser") == 65534,
    "RuntimeDefault seccomp": psc.get("seccompProfile", {}).get("type") == "RuntimeDefault",
    "drop ALL, no add": sc.get("capabilities") == {"drop": ["ALL"]},
    "allowPrivilegeEscalation false": sc.get("allowPrivilegeEscalation") is False,
    "readOnlyRootFilesystem": sc.get("readOnlyRootFilesystem") is True,
    "automountServiceAccountToken false": spec.get("automountServiceAccountToken") is False,
    "memory-backed emptyDir /tmp only": spec.get("volumes") == [{"name": "tmp", "emptyDir": {"medium": "Memory", "sizeLimit": "256Mi"}}],
    "cpu/memory/ephemeral limits": set(c["resources"]["limits"]) == {"cpu", "memory", "ephemeral-storage"},
    "no DNS resolver": spec.get("dnsPolicy") == "None",
    "activeDeadlineSeconds": spec.get("activeDeadlineSeconds") == 86400,
    "token only as a hash": "PROBE_RUNNER_TOKEN" not in env and len(env.get("PROBE_RUNNER_TOKEN_SHA256") or "") == 64,
}
for name, good in checks.items():
    print(("OK " if good else "") + name)
EOF
if [ -f "$OUT/.fail" ]; then failed=$((failed + $(wc -l <"$OUT/.fail"))); rm -f "$OUT/.fail"; fi

log "RBAC and admission policy (as the runner's ServiceAccount)"
SA=system:serviceaccount:$NS:$FULL-probe-runner
for verb in "create pods" "delete pods" "list pods"; do
	expect "runner can $verb" "$("$KUBECTL" auth can-i $verb -n "$NS" --as "$SA")" '^yes$'
done
cannot() { # cannot <description> <can-i args...>
	local what=$1
	shift
	expect "runner cannot $what" "$("$KUBECTL" auth can-i "$@" --as "$SA" 2>/dev/null || true)" '^no$'
}
cannot "exec into Pods" create pods --subresource=exec -n "$NS"
cannot "read Secrets" get secrets -n "$NS"
cannot "create Deployments" create deployments -n "$NS"
cannot "create Pods in kube-system" create pods -n kube-system
cannot "change Pods" patch pods -n "$NS"
bad_pod() { # bad_pod <name> <json patch of spec as python expr>
	python3 - "$OUT/worker-pod.json" "$1" "$2" <<'EOF'
import json, sys
pod = json.load(open(sys.argv[1]))
meta = pod["metadata"]
pod = {"apiVersion": "v1", "kind": "Pod", "spec": pod["spec"],
       "metadata": {"name": sys.argv[2], "labels": meta["labels"], "annotations": meta.get("annotations", {})}}
for k in ("nodeName",):
    pod["spec"].pop(k, None)
exec(sys.argv[3])
print(json.dumps(pod))
EOF
}
try_create() { "$KUBECTL" -n "$NS" --as "$SA" create -f - --dry-run=server 2>&1 || true; }
expect "the worker spec itself is admitted" "$(bad_pod vap-ok 'pass' | try_create)" 'created'
expect "privileged container refused" "$(bad_pod vap-priv 'sc=pod["spec"]["containers"][0]["securityContext"]; sc["privileged"]=True; sc["allowPrivilegeEscalation"]=True' | try_create)" 'denied|forbidden|Forbidden'
expect "hostPath refused" "$(bad_pod vap-host 'pod["spec"]["volumes"].append({"name":"h","hostPath":{"path":"/"}}); pod["spec"]["containers"][0]["volumeMounts"].append({"name":"h","mountPath":"/h"})' | try_create)" 'denied|forbidden|Forbidden'
expect "added capability refused" "$(bad_pod vap-cap 'pod["spec"]["containers"][0]["securityContext"]["capabilities"]["add"]=["NET_ADMIN"]' | try_create)" 'denied|forbidden|Forbidden'
expect "other image as worker refused" "$(bad_pod vap-img 'pod["spec"]["containers"][0]["image"]="busybox:latest"' | try_create)" 'denied|forbidden|Forbidden'
expect "ServiceAccount token refused" "$(bad_pod vap-sa 'pod["spec"]["automountServiceAccountToken"]=True' | try_create)" 'denied|forbidden|Forbidden'
expect "unlabelled Pod refused" "$(bad_pod vap-lbl 'pod["metadata"]["labels"]={"app": "x"}' | try_create)" 'denied|forbidden|Forbidden'

log "session end removes the worker Pod"
out=$(driver cancel "$SESSION")
expect "relay /cancel ended the session" "$(field 'd["runner"].get("ended_sessions")' <<<"$out")" "$SESSION"
wait_until 60 "worker Pod deleted" sh -c "! '$KUBECTL' -n '$NS' get $POD" && ok "worker Pod gone after /cancel end_session"

log "sessionless job gets a one-shot worker"
out=$(driver job - "$LAB_IP" "$OTHER_IP" "$API_SVC")
expect "sessionless job ran in a sandbox Pod" "$(field 'd.get("sandbox_backend")' <<<"$out")" '^kubernetes$'
wait_until 60 "one-shot worker removed" sh -c "[ -z \"\$('$KUBECTL' -n '$NS' get pods -l sandbox.prowl.io/kind=worker -o name)\" ]" && ok "one-shot worker removed"

log "idle reaping"
driver job s-e2e-idle-0001 "$LAB_IP" "$OTHER_IP" "$API_SVC" >/dev/null
expect "idle session has a worker" "$(workers | wc -l | tr -d ' ')" '^1$'
wait_until 90 "idle worker reaped" sh -c "[ -z \"\$('$KUBECTL' -n '$NS' get pods -l sandbox.prowl.io/kind=worker -o name)\" ]" && ok "idle worker reaped (idle 20 s, reaper 5 s)"

log "orphan reaping after a dispatcher restart"
driver job s-e2e-orphan-01 "$LAB_IP" "$OTHER_IP" "$API_SVC" >/dev/null
ORPHAN=$(workers | head -1)
k delete pod -l app.kubernetes.io/component=probe-runner --wait=false >/dev/null
wait_until 120 "orphan removed" sh -c "! '$KUBECTL' -n '$NS' get $ORPHAN" && ok "orphan $ORPHAN removed by the new dispatcher"
k rollout status deploy/$FULL-probe-runner --timeout=120s >/dev/null

log "task-scoped MCP Pod over the attach API"
out=$(driver mcp s-e2e-mcp-00001 "$MCP_IMAGE")
echo "$out" >"$OUT/mcp.json"
expect "MCP start" "$(field 'd["start"][0]' <<<"$out")" '^200$'
expect "MCP initialize" "$(field 'd["initialize"][1].get("result",{}).get("serverInfo",{}).get("name","")' <<<"$out")" '.+'
expect "MCP add(20, 22)" "$(field 'd["add"][1]["result"]["content"][0]["text"]' <<<"$out")" '^42(\.0)?$'
facts=$(field 'd["facts"][1]["result"]["content"][0]["text"]' <<<"$out")
expect "MCP Pod has no network" "$facts" 'blocked|unreachable|Unreachable|timed out|Timeout'
expect "MCP Pod runs as 65534" "$facts" '"uid": 65534'
MCP_POD=$(k get pods -l sandbox.prowl.io/kind=mcp -o name | head -1)
expect "MCP Pod labelled" "$MCP_POD" '^pod/prowl-mcp-echo-'
driver cancel s-e2e-mcp-00001 >/dev/null
wait_until 60 "MCP Pod removed" sh -c "[ -z \"\$('$KUBECTL' -n '$NS' get pods -l sandbox.prowl.io/kind=mcp -o name)\" ]" && ok "MCP Pod removed with the session"

echo
if [ "$failed" -gt 0 ]; then
	echo "$failed check(s) failed (logs in $OUT)"
	exit 1
fi
echo "e2e passed (logs in $OUT)"
