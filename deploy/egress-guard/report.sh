#!/bin/sh
# Summarise what the Prowl egress guard dropped (f1).
#
#   report.sh [--json] [LOGFILE]
#
# Reads kernel log lines with the guard's prefixes (PROWL-EGRESS-DENY,
# PROWL-EGRESS-NEVER, PROWL-EGRESS-FAILCLOSED) from LOGFILE, or from
# `journalctl -k` / `dmesg` when none is given (LOGFILE "-" = stdin), and the
# guard table's counters from nft when it is loaded. Prints totals per
# prefix, the top destinations (address, protocol, port) and sources, and the
# first and last drop seen; --json prints the same as one JSON object.
set -u
JSON=0
if [ "${1:-}" = --json ]; then JSON=1; shift; fi
SRC=${1:-}
NFT=${NFT:-nft}
TOP=${TOP:-15}

lines() {
	if [ "$SRC" = - ]; then cat
	elif [ -n "$SRC" ]; then cat "$SRC"
	elif command -v journalctl >/dev/null 2>&1 && journalctl -k -q -o short-iso --no-pager >/dev/null 2>&1; then
		journalctl -k -q -o short-iso --no-pager
	else dmesg 2>/dev/null
	fi
}

counters=""
if command -v "$NFT" >/dev/null 2>&1 && "$NFT" list table inet prowl_egress >/dev/null 2>&1; then
	counters=$("$NFT" list counters table inet prowl_egress 2>/dev/null |
		awk '/counter / {name=$2} /packets/ {for (i=1;i<=NF;i++) if ($i=="packets") p=$(i+1); else if ($i=="bytes") b=$(i+1); print name, p, b}')
fi

lines | grep -E 'PROWL-EGRESS-(DENY|NEVER|FAILCLOSED)' | awk -v json="$JSON" -v top="$TOP" -v counters="$counters" '
function field(name,    i, kv) {
	for (i = 1; i <= NF; i++) if (index($i, name "=") == 1) return substr($i, length(name) + 2)
	return ""
}
{
	kind = "DENY"
	if ($0 ~ /PROWL-EGRESS-NEVER/) kind = "NEVER"
	else if ($0 ~ /PROWL-EGRESS-FAILCLOSED/) kind = "FAILCLOSED"
	dst = field("DST"); src = field("SRC"); proto = field("PROTO"); port = field("DPT")
	total[kind]++; n++
	key = dst " " proto (port != "" ? "/" port : "")
	dests[key]++; srcs[src]++
	if (first == "") first = $1 " " $2
	last = $1 " " $2
}
function topn(arr, label,    k, i, j, best, bestk, used, out, cnt) {
	out = ""; cnt = 0
	for (i = 0; i < top; i++) {
		best = 0; bestk = ""
		for (k in arr) if (!(k in used) && arr[k] > best) { best = arr[k]; bestk = k }
		if (bestk == "") break
		used[bestk] = 1
		if (json == 1) out = out (cnt++ ? "," : "") "{\"" label "\":\"" bestk "\",\"drops\":" best "}"
		else out = out sprintf("  %7d  %s\n", best, bestk)
	}
	return out
}
END {
	if (json == 1) {
		printf "{\"drops\":%d,\"by_kind\":{", n
		sep = ""; for (k in total) { printf "%s\"%s\":%d", sep, k, total[k]; sep = "," }
		printf "},\"first\":\"%s\",\"last\":\"%s\",", first, last
		printf "\"destinations\":[%s],\"sources\":[%s],\"counters\":{", topn(dests, "destination"), topn(srcs, "source")
		sep = ""; m = split(counters, c, "\n")
		for (i = 1; i <= m; i++) { split(c[i], f, " "); if (f[1] != "") { printf "%s\"%s\":{\"packets\":%d,\"bytes\":%d}", sep, f[1], f[2], f[3]; sep = "," } }
		print "}}"
		exit
	}
	printf "Prowl egress guard: %d dropped connection attempts in the log\n", n
	for (k in total) printf "  %-11s %d\n", k, total[k]
	if (n) printf "first %s, last %s\n", first, last
	if (counters != "") {
		print "nft counters (since the table was loaded):"
		m = split(counters, c, "\n")
		for (i = 1; i <= m; i++) { split(c[i], f, " "); if (f[1] != "") printf "  %-8s %s packets, %s bytes\n", f[1], f[2], f[3] }
	}
	if (n) {
		print "top destinations (address protocol/port):"; printf "%s", topn(dests, "destination")
		print "top sources:"; printf "%s", topn(srcs, "source")
	}
}'
