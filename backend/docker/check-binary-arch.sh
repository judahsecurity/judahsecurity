#!/bin/sh
# Build-time check that copied binaries match the image architecture (q4, P79).
#
# Usage: check-binary-arch.sh [--arch ARCH] [--require-elf] PATH...
#
# ARCH is a Docker/Go architecture name (amd64, arm64, 386, arm, ppc64le,
# s390x, riscv64). It defaults to $TARGETARCH, else to the running machine
# (uname -m). Each PATH is a file or a directory (its regular files, not
# recursive). An ELF file whose machine field is not ARCH fails the check;
# a file that is not ELF (a script) is skipped, or fails with --require-elf.
# Exit status: 0 all match, 1 a mismatch or missing file, 2 usage error.
#
# POSIX sh plus od, so it runs in Debian, Alpine (busybox) and distroless-debug
# build stages. Keep backend/docker/ and aegis-oracle/docker/ copies identical.
set -u

arch="${TARGETARCH:-}"
require_elf=0
while [ $# -gt 0 ]; do
    case "$1" in
        --arch) [ $# -ge 2 ] || { echo "check-binary-arch: --arch needs a value" >&2; exit 2; }
                arch="$2"; shift 2 ;;
        --require-elf) require_elf=1; shift ;;
        --) shift; break ;;
        -*) echo "check-binary-arch: unknown option $1" >&2; exit 2 ;;
        *) break ;;
    esac
done
[ $# -gt 0 ] || { echo "usage: check-binary-arch.sh [--arch ARCH] [--require-elf] PATH..." >&2; exit 2; }

if [ -z "$arch" ]; then
    case "$(uname -m)" in
        x86_64|amd64) arch=amd64 ;;
        aarch64|arm64) arch=arm64 ;;
        i386|i686) arch=386 ;;
        armv7l|armv6l|arm) arch=arm ;;
        ppc64le) arch=ppc64le ;;
        s390x) arch=s390x ;;
        riscv64) arch=riscv64 ;;
        *) echo "check-binary-arch: cannot map machine $(uname -m); pass --arch" >&2; exit 2 ;;
    esac
fi

# ELF e_machine values (System V ABI).
case "$arch" in
    amd64) want=62 ;;
    arm64) want=183 ;;
    386) want=3 ;;
    arm) want=40 ;;
    ppc64le) want=21 ;;
    s390x) want=22 ;;
    riscv64) want=243 ;;
    *) echo "check-binary-arch: unsupported architecture '$arch'" >&2; exit 2 ;;
esac

machine_name() {
    case "$1" in
        62) echo amd64 ;; 183) echo arm64 ;; 3) echo 386 ;; 40) echo arm ;;
        21) echo ppc64 ;; 22) echo s390x ;; 243) echo riscv64 ;; *) echo "e_machine=$1" ;;
    esac
}

# Bytes at offset $2, count $3, as space-separated decimals.
bytes() {
    od -An -tu1 -j "$2" -N "$3" "$1" 2>/dev/null | tr -s ' \n' '  ' | sed 's/^ *//;s/ *$//'
}

status=0
checked=0

check_file() {
    f="$1"
    magic="$(bytes "$f" 0 4)"
    if [ "$magic" != "127 69 76 70" ]; then
        if [ "$require_elf" -eq 1 ]; then
            echo "check-binary-arch: $f is not an ELF binary" >&2
            status=1
        fi
        return
    fi
    data="$(bytes "$f" 5 1)"
    set -- $(bytes "$f" 18 2)
    if [ $# -ne 2 ]; then
        echo "check-binary-arch: $f has a truncated ELF header" >&2
        status=1
        return
    fi
    if [ "$data" = "2" ]; then
        machine=$(( $1 * 256 + $2 ))   # big-endian
    else
        machine=$(( $2 * 256 + $1 ))   # little-endian
    fi
    checked=$((checked + 1))
    if [ "$machine" -ne "$want" ]; then
        echo "check-binary-arch: $f is built for $(machine_name "$machine"), image is $arch" >&2
        status=1
    fi
}

for path in "$@"; do
    if [ -d "$path" ]; then
        for f in "$path"/* "$path"/.[!.]*; do
            [ -f "$f" ] && [ ! -L "$f" ] && check_file "$f"
        done
    elif [ -f "$path" ]; then
        check_file "$path"
    else
        echo "check-binary-arch: $path does not exist" >&2
        status=1
    fi
done

if [ "$status" -eq 0 ]; then
    echo "check-binary-arch: $checked ELF file(s) match $arch"
fi
exit "$status"
