#!/usr/bin/env bash
# Live check of the sandbox ValidatingAdmissionPolicy (f1).
#
# Starts a k3s API server in a Docker container (no agent: nothing is
# scheduled or run, so no runc, images or CNI are needed), installs the
# chart's sandbox namespace, probe-runner ServiceAccount, Role and the
# admission policy for each value profile, and sends every Pod written by
# admission_cases.py (built with backend/probe_sandbox/kube_backend.py from
# the rendered runner environment) as a server-side dry run *as the runner's
# ServiceAccount*. allow--* must be admitted, deny--* refused by the policy.
#
#   K3S_BIN=/path/to/k3s deploy/helm/test/admission-live.sh
#
# HELM / KUBECTL / PYTHON override the binaries; PROFILES the value profiles
# (each layered on minimal.yaml); KEEP=1 leaves the container running.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
CHART=$(cd "$HERE/../prowl" && pwd)
HELM=${HELM:-helm}
KUBECTL=${KUBECTL:-kubectl}
PYTHON=${PYTHON:-python3}
NODE=${NODE:-prowl-k3s-admission}
API_PORT=${API_PORT:-16453}
NODE_IMAGE=${NODE_IMAGE:-python:3.11-slim}
KUBE_VERSION=${KUBE_VERSION:-1.31.0}
PROFILES=(${PROFILES:-full host-mounts e2e-k3s})
OUT=${OUT:-$(mktemp -d)}
mkdir -p "$OUT"
export KUBECONFIG=$OUT/kubeconfig
REL=rel
NS=prowl
SA=system:serviceaccount:$NS:$REL-prowl-probe-runner
failed=0
passed=0

ok() { passed=$((passed + 1)); [ "${VERBOSE:-0}" = 1 ] && echo "ok   $*" || true; }
bad() { echo "FAIL $*"; failed=$((failed + 1)); }
cleanup() {
	if [ "${KEEP:-0}" = 1 ]; then
		echo "KEEP=1: $NODE left running (KUBECONFIG=$KUBECONFIG)"
	else
		docker rm -f "$NODE" >/dev/null 2>&1 || true
	fi
}
trap cleanup EXIT

: "${K3S_BIN:?K3S_BIN (k3s binary) is required}"
docker rm -f "$NODE" >/dev/null 2>&1 || true
docker run -d --name "$NODE" --tmpfs /var/lib/rancher:exec -v "$K3S_BIN:/usr/local/bin/k3s:ro" \
	-p "127.0.0.1:$API_PORT:6443" "$NODE_IMAGE" \
	/usr/local/bin/k3s server --disable-agent --disable=traefik,metrics-server,coredns,local-storage,servicelb \
	--kube-apiserver-arg=feature-gates=UserNamespacesSupport=true,ProcMountType=true \
	--write-kubeconfig-mode=644 --tls-san=127.0.0.1 >/dev/null
for _ in $(seq 1 90); do
	docker exec "$NODE" test -f /etc/rancher/k3s/k3s.yaml 2>/dev/null && break
	if [ "$(docker inspect -f '{{.State.Running}}' "$NODE")" != true ]; then
		docker logs "$NODE" 2>&1 | tail -5
		echo "k3s exited"
		exit 1
	fi
	sleep 2
done
docker exec "$NODE" cat /etc/rancher/k3s/k3s.yaml | sed "s#https://127.0.0.1:6443#https://127.0.0.1:$API_PORT#" >"$KUBECONFIG"
chmod 600 "$KUBECONFIG"
for _ in $(seq 1 90); do
	"$KUBECTL" get --raw /readyz >/dev/null 2>&1 && break
	sleep 2
done
echo "API server: $("$KUBECTL" version -o json | "$PYTHON" -c 'import json,sys; print(json.load(sys.stdin)["serverVersion"]["gitVersion"])')"
"$KUBECTL" create namespace "$NS" >/dev/null

for p in "${PROFILES[@]}"; do
	r=$OUT/$p.yaml
	"$HELM" template "$REL" "$CHART" -n "$NS" -f "$HERE/values/minimal.yaml" -f "$HERE/values/$p.yaml" \
		--kube-version "$KUBE_VERSION" >"$r"
	cases=$OUT/cases-$p
	rm -rf "$cases"
	sbx=$("$PYTHON" "$HERE/admission_cases.py" "$r" "$cases")
	# Only the objects the policy check needs (no workloads).
	"$PYTHON" - "$r" "$OUT/$p-policy.yaml" <<'EOF'
import sys, yaml
keep = {"Namespace", "ServiceAccount", "Role", "RoleBinding", "ValidatingAdmissionPolicy",
        "ValidatingAdmissionPolicyBinding"}
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d and d["kind"] in keep]
for d in docs:
    if d["kind"] in ("ServiceAccount", "Role", "RoleBinding"):
        d["metadata"].setdefault("namespace", "prowl")
yaml.safe_dump_all(docs, open(sys.argv[2], "w"))
EOF
	"$KUBECTL" delete validatingadmissionpolicybinding,validatingadmissionpolicy --all --wait >/dev/null 2>&1 || true
	"$KUBECTL" apply -f "$OUT/$p-policy.yaml" >/dev/null
	# RuntimeClass admission refuses unknown classes before the policy runs.
	for name in $(grep -ho "runtimeClassName\": \"[a-z0-9-]*" "$cases"/*.json | sort -u | cut -d'"' -f3); do
		printf 'apiVersion: node.k8s.io/v1\nkind: RuntimeClass\nmetadata: {name: %s}\nhandler: %s\n' "$name" "$name" |
			"$KUBECTL" apply -f - >/dev/null
	done
	for _ in $(seq 1 60); do
		"$KUBECTL" -n "$sbx" get serviceaccount default >/dev/null 2>&1 && break
		sleep 1
	done
	# The policy is compiled asynchronously: wait until a refused case is refused.
	probe=$(ls "$cases"/deny--node-name.json)
	for _ in $(seq 1 60); do
		out=$("$KUBECTL" -n "$sbx" --as "$SA" create --dry-run=server -f "$probe" 2>&1 || true)
		grep -q "ValidatingAdmissionPolicy" <<<"$out" && break
		sleep 2
	done
	for f in "$cases"/*.json; do
		name=$(basename "$f" .json)
		out=$("$KUBECTL" -n "$sbx" --as "$SA" create --dry-run=server -f "$f" 2>&1 || true)
		case "$name" in
		allow--*)
			if grep -q "created (server dry run)" <<<"$out"; then ok "$p $name"; else bad "$p $name: $out"; fi
			;;
		deny--*)
			if grep -q "ValidatingAdmissionPolicy" <<<"$out"; then
				ok "$p $name (policy: $(sed -n 's/.*denied request: //p' <<<"$out" | head -1 | cut -c1-90))"
			elif grep -q "violates PodSecurity" <<<"$out"; then
				ok "$p $name (Pod Security, before the policy)"
			else
				bad "$p $name: not refused: $out"
			fi
			;;
		strip--*)
			# Feature-gated fields (hostUsers, procMount): refused by the policy
			# where the gate is on, dropped by the API server where it is off.
			out=$("$KUBECTL" -n "$sbx" --as "$SA" create --dry-run=server -o json -f "$f" 2>&1 || true)
			if grep -q "ValidatingAdmissionPolicy" <<<"$out"; then
				ok "$p $name (policy)"
			elif grep -q "violates PodSecurity" <<<"$out"; then
				ok "$p $name (Pod Security, before the policy)"
			elif grep -q '"kind": "Pod"' <<<"$out" && ! grep -q '"hostUsers": true\|"procMount": "Unmasked"' <<<"$out"; then
				ok "$p $name (field dropped by the API server: feature gate off)"
			else
				bad "$p $name: admitted with the field: $out"
			fi
			;;
		esac
	done
	echo "$p: $(ls "$cases" | wc -l | tr -d ' ') cases"
done

echo "$passed passed, $failed failed"
[ "$failed" = 0 ]
