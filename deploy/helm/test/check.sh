#!/usr/bin/env bash
# Cluster-free checks of the prowl Helm chart.
#
#   1. helm lint --strict with every value profile in values/
#   2. helm template per profile for each supported Kubernetes minor; two
#      renders must be identical (no random or time-dependent output)
#   3. kubeconform -strict against that minor's schemas (skipped when
#      kubeconform is missing or SKIP_KUBECONFORM=1)
#   4. structural properties of every render (assert_rendered.py: hardening,
#      RBAC, sandbox NetworkPolicies, egress ranges, ...)
#   5. inputs the chart must refuse
#
# HELM / KUBECONFORM / PYTHON override the binaries; OUT keeps the renders.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
CHART=$(cd "$HERE/../prowl" && pwd)
OUT=${OUT:-$(mktemp -d)}
mkdir -p "$OUT"
HELM=${HELM:-helm}
KUBECONFORM=${KUBECONFORM:-kubeconform}
PYTHON=${PYTHON:-python3}
VERSIONS=(${KUBE_VERSIONS:-1.30.0 1.31.0 1.32.0 1.33.0})
PROFILES=(minimal full no-netpol public-ranges)
failed=0
fail() { echo "FAIL: $*"; failed=$((failed + 1)); }
render() { "$HELM" template rel "$CHART" -n prowl "$@"; }

have_kc=1
if [ "${SKIP_KUBECONFORM:-0}" = 1 ] || ! command -v "$KUBECONFORM" >/dev/null 2>&1; then
	have_kc=0
	echo "note: kubeconform not run (missing or SKIP_KUBECONFORM=1)"
fi

for p in "${PROFILES[@]}"; do
	f=$HERE/values/$p.yaml
	"$HELM" lint --strict "$CHART" -f "$f" --kube-version "${VERSIONS[-1]}" >"$OUT/lint-$p.log" 2>&1 ||
		fail "helm lint $p: $(tail -5 "$OUT/lint-$p.log")"
	for v in "${VERSIONS[@]}"; do
		r=$OUT/$p-$v.yaml
		if ! render -f "$f" --kube-version "$v" >"$r" 2>"$r.err"; then
			fail "render $p $v: $(cat "$r.err")"
			continue
		fi
		render -f "$f" --kube-version "$v" | cmp -s - "$r" || fail "render $p $v differs between runs"
		if [ "$have_kc" = 1 ]; then
			"$KUBECONFORM" -strict -summary -kubernetes-version "$v" -cache "${KC_CACHE:-$OUT}" "$r" >"$r.kc" 2>&1 ||
				fail "kubeconform $p $v: $(grep -v '^Summary' "$r.kc" | head -5)"
		fi
	done
	"$PYTHON" "$HERE/assert_rendered.py" "$p" "$OUT/$p-${VERSIONS[-1]}.yaml" || fail "properties $p"
	echo "$p: lint, ${#VERSIONS[@]} renders$([ "$have_kc" = 1 ] && echo ', kubeconform'), properties"
done

# The live e2e profile layered on minimal renders too.
r=$OUT/e2e.yaml
if render -f "$HERE/values/minimal.yaml" -f "$HERE/values/e2e-k3s.yaml" --kube-version "${VERSIONS[-1]}" >"$r" 2>"$r.err"; then
	"$PYTHON" "$HERE/assert_rendered.py" e2e "$r" || fail "properties e2e"
else
	fail "render e2e: $(cat "$r.err")"
fi

refuse() { # refuse <reason> <expected message> <helm args...>
	local reason=$1 want=$2
	shift 2
	if out=$(render --kube-version "${VERSIONS[-1]}" "$@" 2>&1); then
		fail "accepted: $reason"
	elif ! grep -q -- "$want" <<<"$out"; then
		fail "refused for another reason: $reason: $out"
	fi
}
refuse "no secrets" "secrets.values.SECRET_KEY is required"
refuse "short relay token" "must be at least 24" \
	--set secrets.values.SECRET_KEY=x --set secrets.values.POSTGRES_PASSWORD=x \
	--set secrets.values.AGENT_PROBE_RUNNER_TOKEN=short --set secrets.values.PROBE_RUNNER_TOKEN=runner-token-0123456789abcdef
refuse "Kubernetes older than the admission API" "incompatible with Kubernetes" \
	-f "$HERE/values/minimal.yaml" --kube-version 1.27.0
refuse "KVM hostpath under Pod Security restricted" "Pod Security restricted" \
	-f "$HERE/values/minimal.yaml" --set sandbox.worker.kvm.enabled=true \
	--set sandbox.worker.kvm.mode=hostpath --set sandbox.createNamespace=true --set sandbox.namespace=prowl-sbx
refuse "unknown KVM mode" "kvm.mode must be resource or hostpath" \
	-f "$HERE/values/minimal.yaml" --set sandbox.worker.kvm.enabled=true --set sandbox.worker.kvm.mode=host

if [ "$failed" -gt 0 ]; then
	echo "$failed check(s) failed (renders in $OUT)"
	exit 1
fi
echo "chart checks passed (renders in $OUT)"
