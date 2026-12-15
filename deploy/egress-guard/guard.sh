#!/bin/sh
# Prowl host egress guard: load the nftables allowlist for probe-egress and
# keep its address sets current (f1). POSIX sh + nft + curl or wget.
#
# Environment:
#   GUARD_MODE          log (default) or enforce. enforce fails closed: when
#                       the ruleset cannot be loaded, a table that drops all
#                       new traffic from GUARD_SOURCE_CIDR is loaded instead
#                       (and the full ruleset is retried every interval); if
#                       even that cannot be loaded the guard exits 2.
#   GUARD_SOURCE_CIDR   probe-egress's address (the only sandbox component
#                       with a route out), e.g. 172.30.250.7/32. Required.
#   GUARD_RULES         reviewed initial ruleset (default
#                       /rules/prowl-egress.nft). Without it and with a feed,
#                       the full ruleset is fetched (format=nft).
#   GUARD_FEED_URL      .../api/v1/admin/sandbox/egress-guard/feed. Empty:
#                       static mode (load GUARD_RULES once, no refresh).
#   GUARD_TOKEN_FILE    file holding AGENT_EGRESS_GUARD_FEED_TOKEN (re-read
#                       on every request).
#   GUARD_INTERVAL      seconds between refreshes when the scope does not
#                       change (DNS re-resolution), default 60. Scope changes
#                       are long-polled: they arrive within about a second.
#   GUARD_EXTRA_HOSTS   comma list added to the scope (e.g. package mirrors).
#   GUARD_KEEP_ON_EXIT  1: leave the table loaded when the guard stops
#                       (default in enforce mode: a stopped guard stays
#                       closed); 0: delete it (default in log mode).
#   GUARD_ONCE=1        apply (or refresh) once and exit: cron / systemd timer.
#   GUARD_STATE_DIR     default /run/prowl-egress (last applied files, status).
#
# SIGHUP refreshes at once. Status: $GUARD_STATE_DIR/status (one line).
set -u

MODE=${GUARD_MODE:-log}
SRC=${GUARD_SOURCE_CIDR:-}
RULES=${GUARD_RULES:-/rules/prowl-egress.nft}
FEED=${GUARD_FEED_URL:-}
TOKEN_FILE=${GUARD_TOKEN_FILE:-}
INTERVAL=${GUARD_INTERVAL:-60}
EXTRA=${GUARD_EXTRA_HOSTS:-}
STATE=${GUARD_STATE_DIR:-/run/prowl-egress}
TABLE=prowl_egress
NFT=${NFT:-nft}
if [ "$MODE" = enforce ]; then KEEP=${GUARD_KEEP_ON_EXIT:-1}; else KEEP=${GUARD_KEEP_ON_EXIT:-0}; fi

log() { echo "prowl-egress-guard: $*" >&2; }
die() { log "$*"; exit 1; }

case "$MODE" in log | enforce) ;; *) die "GUARD_MODE must be log or enforce" ;; esac
[ -n "$SRC" ] || die "GUARD_SOURCE_CIDR is required (probe-egress's address)"
case "$INTERVAL" in '' | *[!0-9]*) die "GUARD_INTERVAL must be a number of seconds" ;; esac
[ "$INTERVAL" -ge 5 ] || INTERVAL=5
[ "$INTERVAL" -le 55 ] && POLL=$INTERVAL || POLL=55
mkdir -p "$STATE" || die "cannot create $STATE"
command -v "$NFT" >/dev/null 2>&1 || die "nft not found"

status() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" >"$STATE/status.tmp" && mv "$STATE/status.tmp" "$STATE/status"; }

urlencode() { # only what CIDRs and host lists need
	printf '%s' "$1" | sed -e 's/%/%25/g' -e 's#/#%2F#g' -e 's/:/%3A/g' -e 's/,/%2C/g'
}

fetch() { # fetch <out file> <query string> <max seconds>
	out=$1 query=$2 max=$3
	url="$FEED?source_cidr=$(urlencode "$SRC")&mode=$MODE&$query"
	[ -n "$EXTRA" ] && url="$url&extra_hosts=$(urlencode "$EXTRA")"
	token=""
	[ -n "$TOKEN_FILE" ] && token=$(cat "$TOKEN_FILE" 2>/dev/null)
	[ -n "$token" ] || { log "no feed token (GUARD_TOKEN_FILE)"; return 1; }
	# In the background so SIGHUP / SIGTERM interrupt a long poll.
	if command -v curl >/dev/null 2>&1; then
		curl -fsS -m "$max" -H "Authorization: Bearer $token" -o "$out.part" "$url" &
	else
		wget -q -T "$max" --header "Authorization: Bearer $token" -O "$out.part" "$url" &
	fi
	pid=$!
	wait "$pid"
	rc=$?
	if [ "$rc" -gt 128 ]; then
		kill "$pid" 2>/dev/null
		wait "$pid" 2>/dev/null
		return 1
	fi
	[ "$rc" = 0 ] || return 1
	mv "$out.part" "$out"
}

family() { case "$SRC" in *:*) echo ip6 ;; *) echo ip ;; esac; }

fail_closed() {
	f=$(family)
	cat >"$STATE/failclosed.nft" <<EOF
table inet $TABLE
delete table inet $TABLE
table inet $TABLE {
  counter denied { }
  chain forward {
    type filter hook forward priority -10; policy accept;
    $f saddr $SRC ct state established,related accept
    $f saddr $SRC log prefix "PROWL-EGRESS-FAILCLOSED " counter name denied drop
  }
}
EOF
	if "$NFT" -f "$STATE/failclosed.nft"; then
		log "FAIL-CLOSED: the allowlist could not be loaded; all new traffic from $SRC is dropped"
		status "fail-closed"
		CLOSED=1
	else
		log "cannot load even the fail-closed table: exiting"
		status "error: cannot load nftables"
		exit 2
	fi
}

load_full() { # load_full <file>: check, then apply (one nft transaction)
	if "$NFT" -c -f "$1" && "$NFT" -f "$1"; then
		CLOSED=0
		APPLIED=$(sed -n 's/^# scope-hash: //p' "$1" | head -1)
		cp "$1" "$STATE/applied.nft"
		log "ruleset loaded ($MODE, scope-hash ${APPLIED:-?})"
		status "ok $MODE scope-hash ${APPLIED:-?}"
		return 0
	fi
	log "ruleset $1 failed to load"
	return 1
}

initial() {
	if [ -f "$RULES" ]; then
		if grep -q '^# mode:' "$RULES" && ! grep -q "^# mode: $MODE\$" "$RULES"; then
			log "warning: $RULES was exported for another mode than GUARD_MODE=$MODE"
		fi
		load_full "$RULES" && return 0
	elif [ -n "$FEED" ] && fetch "$STATE/full.nft" "format=nft" 30; then
		load_full "$STATE/full.nft" && return 0
	else
		log "no ruleset: neither $RULES nor a reachable feed"
	fi
	[ "$MODE" = enforce ] && fail_closed
	return 1
}

table_present() { "$NFT" list table inet "$TABLE" >/dev/null 2>&1; }

refresh() { # one refresh round; long-polls the feed for a scope change
	wait=""
	[ -n "${KEY:-}" ] && wait="&wait_scope=$KEY&timeout=$POLL"
	if ! fetch "$STATE/sets.nft" "format=nft-sets$wait" $((POLL + 15)); then
		if [ "$HUPPED" = 1 ]; then
			HUPPED=0
			return 0
		fi
		log "feed unreachable; keeping the current sets"
		status "stale $MODE scope-hash ${APPLIED:-?} (feed unreachable)"
		return 1
	fi
	KEY=$(sed -n 's/^# scope-key: //p' "$STATE/sets.nft" | head -1)
	hash=$(sed -n 's/^# scope-hash: //p' "$STATE/sets.nft" | head -1)
	if [ "${CLOSED:-0}" = 1 ] || ! table_present || ! "$NFT" list set inet "$TABLE" allow4 >/dev/null 2>&1; then
		# Fail-closed, or someone flushed the ruleset: reload the full ruleset.
		if fetch "$STATE/full.nft" "format=nft" 30 && load_full "$STATE/full.nft"; then
			return 0
		fi
		if [ "$MODE" = enforce ] && { [ "${CLOSED:-0}" != 1 ] || ! table_present; }; then
			fail_closed
		fi
		return 1
	fi
	[ "$hash" = "${APPLIED:-}" ] && return 0
	if "$NFT" -c -f "$STATE/sets.nft" && "$NFT" -f "$STATE/sets.nft"; then
		APPLIED=$hash
		cp "$STATE/sets.nft" "$STATE/applied-sets.nft"
		log "sets refreshed: $(sed -n 's/^# addresses: //p' "$STATE/sets.nft") (scope-hash $hash)"
		status "ok $MODE scope-hash $hash"
		return 0
	fi
	log "set refresh failed to load; the previous sets stay in force"
	status "stale $MODE scope-hash ${APPLIED:-?} (refresh rejected)"
	return 1
}

cleanup() {
	if [ "$KEEP" = 1 ]; then
		log "stopping; table inet $TABLE left in place (GUARD_KEEP_ON_EXIT=1)"
	else
		"$NFT" delete table inet "$TABLE" 2>/dev/null
		log "stopping; table inet $TABLE removed"
	fi
	exit 0
}

CLOSED=0
APPLIED=""
KEY=""
HUPPED=0
initial
if [ -z "$FEED" ]; then
	[ "${GUARD_ONCE:-0}" = 1 ] && exit 0
	trap cleanup TERM INT
	log "static mode (no GUARD_FEED_URL): no refresh"
	while :; do sleep 3600 & wait $!; done
fi
if [ "${GUARD_ONCE:-0}" = 1 ]; then
	KEY="" refresh
	exit $?
fi
trap cleanup TERM INT
trap 'KEY=""; HUPPED=1; log "SIGHUP: refreshing now"' HUP
# Each round long-polls: it returns on a scope change or after $POLL seconds.
while :; do
	refresh || sleep 5
done
