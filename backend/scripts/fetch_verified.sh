#!/bin/sh
# fetch_verified.sh URL OUT [NAME]
#
# Download URL to OUT and check it against /tools-checksums.sha256
# (backend/tool-checksums.sha256), keyed by NAME or else the URL's file name
# (NAME is for releases that use one file name for every architecture). A file with no
# checksum line, or a mismatch, is deleted and the script fails, so the caller's
# "|| echo skipped" leaves the tool out instead of installing an unchecked binary.
set -eu
url=$1
out=$2
sums=${TOOL_CHECKSUMS:-/tools-checksums.sha256}
name=${3:-$(basename "$url")}
expected=$(awk -v f="$name" '$1 !~ /^#/ && $2 == f {print $1}' "$sums")
if [ -z "$expected" ]; then
    echo "fetch_verified: no checksum for $name in $sums" >&2
    exit 1
fi
if command -v wget >/dev/null 2>&1; then
    wget -q "$url" -O "$out"
else
    curl -fsSL "$url" -o "$out"
fi
actual=$(sha256sum "$out" | cut -d' ' -f1)
if [ "$actual" != "$expected" ]; then
    echo "fetch_verified: checksum mismatch for $name (got $actual)" >&2
    rm -f "$out"
    exit 1
fi
