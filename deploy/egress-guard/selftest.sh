#!/bin/sh
# Check that the Prowl egress guard is doing its job (f1).
#
#   selftest.sh --in HOST:PORT --out HOST:PORT [--exec CMD] [--timeout S] [--no-never]
#
# From the guarded source (by default inside the probe-egress container:
# `docker exec <probe-egress>`; any other prefix with --exec, e.g.
# "nsenter --net=/run/netns/x"), opens a TCP connection to
#   --in   an in-scope destination: must connect (or be refused by the
#          destination itself, which still proves the packet got through);
#   --out  an out-of-scope destination: must time out (dropped);
#   169.254.169.254:80 (skip with --no-never): must time out (never-list).
# Run it with the guard in enforce mode. On the guard's host it also checks
# that the table is loaded and that its denied / never counters went up.
# Exit 0 when every check passes. The source needs python3 (probe-egress has).
set -u
IN="" OUT="" EXEC="" TIMEOUT=5 NEVER=1
NFT=${NFT:-nft}
while [ $# -gt 0 ]; do
	case "$1" in
	--in) IN=$2; shift 2 ;;
	--out) OUT=$2; shift 2 ;;
	--exec) EXEC=$2; shift 2 ;;
	--timeout) TIMEOUT=$2; shift 2 ;;
	--no-never) NEVER=0; shift ;;
	*) echo "usage: $0 --in HOST:PORT --out HOST:PORT [--exec CMD] [--timeout S] [--no-never]" >&2; exit 2 ;;
	esac
done
[ -n "$IN" ] && [ -n "$OUT" ] || { echo "--in and --out are required" >&2; exit 2; }
if [ -z "$EXEC" ]; then
	cid=$(docker compose ps -q probe-egress 2>/dev/null | head -1)
	[ -n "$cid" ] || { echo "no probe-egress container (docker compose ps); pass --exec" >&2; exit 2; }
	EXEC="docker exec $cid"
fi

failed=0
ok() { echo "ok   $*"; }
bad() { echo "FAIL $*"; failed=$((failed + 1)); }

probe() { # probe HOST:PORT -> connected | refused | timeout | error:...
	host=${1%:*} port=${1##*:}
	host=$(echo "$host" | tr -d '[]')
	# shellcheck disable=SC2086
	$EXEC python3 -I -c '
import socket, sys
host, port, timeout = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
try:
    socket.create_connection((host, port), timeout=timeout).close()
    print("connected")
except ConnectionRefusedError:
    print("refused")
except (socket.timeout, TimeoutError):
    print("timeout")
except OSError as exc:
    print("error:%s" % exc.__class__.__name__)
' "$host" "$port" "$TIMEOUT" 2>&1 | tail -1
}

counter() { # counter NAME -> packets (or empty)
	"$NFT" list counter inet prowl_egress "$1" 2>/dev/null | awk '/packets/ {for (i=1;i<=NF;i++) if ($i=="packets") print $(i+1)}'
}

have_nft=0
if command -v "$NFT" >/dev/null 2>&1 && "$NFT" list table inet prowl_egress >/dev/null 2>&1; then
	have_nft=1
	ok "table inet prowl_egress is loaded"
	"$NFT" list chain inet prowl_egress forward 2>/dev/null | grep -q 'PROWL-EGRESS-DENY.* drop' &&
		ok "deny rule drops (enforce mode)" || bad "deny rule does not drop: the guard is in log mode"
else
	echo "note: nft table not visible here; counters not checked (run on the guard's host for that)"
fi
denied0=$(counter denied) never0=$(counter never)

r=$(probe "$IN")
case "$r" in
connected | refused) ok "in-scope $IN reachable ($r)" ;;
*) bad "in-scope $IN: $r (the guard or the network drops it)" ;;
esac
r=$(probe "$OUT")
[ "$r" = timeout ] && ok "out-of-scope $OUT dropped (timeout)" || bad "out-of-scope $OUT: $r (expected a drop)"
if [ "$NEVER" = 1 ]; then
	r=$(probe 169.254.169.254:80)
	[ "$r" = timeout ] && ok "metadata 169.254.169.254:80 dropped" || bad "metadata 169.254.169.254:80: $r"
fi

if [ "$have_nft" = 1 ]; then
	denied1=$(counter denied) never1=$(counter never)
	[ "${denied1:-0}" -gt "${denied0:-0}" ] && ok "denied counter $denied0 -> $denied1" ||
		bad "denied counter did not move ($denied0 -> $denied1): drops come from elsewhere"
	if [ "$NEVER" = 1 ]; then
		[ "${never1:-0}" -gt "${never0:-0}" ] && ok "never counter $never0 -> $never1" ||
			bad "never counter did not move ($never0 -> $never1)"
	fi
fi
[ "$failed" = 0 ] && echo "egress guard selftest passed" || echo "egress guard selftest: $failed check(s) failed"
[ "$failed" = 0 ]
