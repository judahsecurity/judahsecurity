#!/bin/sh
# =============================================================================
# ASM Platform - backup
# =============================================================================
#
# One backup set per run, in its own timestamped directory under BACKUP_DIR:
#
#   db.dump            pg_dump custom format (restore with pg_restore)
#   evidence.tar.gz    AEGIS_EVIDENCE_DIR (redacted agent evidence), if set
#   archives.tar.gz    AGENT_RUN_ARCHIVE_DIR (local run archives), if present
#   workspaces.tar.gz  AGENT_WORKSPACE_DIR (run workspaces), if present
#   SHA256SUMS         checksums of the files above
#
# A set is written to a ".partial" directory and only renamed into place when
# every step succeeded; only then are sets beyond BACKUP_KEEP removed, oldest
# first. A failed run never rotates out a good backup.
#
# Usage: scripts/backup.sh [--dry-run] [--dest DIR] [--keep N] [--no-files]
#
# Database (required; the script refuses to run without one of these):
#   DATABASE_URL                  postgresql://user:pass@host:port/db
#   PGHOST + PGDATABASE (+PGUSER, PGPASSWORD, PGPORT)   libpq variables
#   BACKUP_PG_DOCKER_SERVICE=db   run pg_dump inside that docker compose
#                                 service; needs POSTGRES_USER and POSTGRES_DB
# Options (environment):
#   BACKUP_DIR (default ./backups), BACKUP_KEEP (default 7)
#   AEGIS_EVIDENCE_DIR, AGENT_RUN_ARCHIVE_DIR (default ~/.aegis/archives),
#   AGENT_WORKSPACE_DIR (default /tmp/prowl-workspace)
#
# Exit codes: 0 ok, 1 a backup step failed, 2 bad usage or configuration.
# =============================================================================

set -eu

DRY_RUN=0
WITH_FILES=1
DEST=${BACKUP_DIR:-./backups}
KEEP=${BACKUP_KEEP:-7}

say() { printf '%s\n' "$*"; }
fail() { printf 'backup: %s\n' "$1" >&2; exit "${2:-1}"; }
usage() {
    # The header comment between the two rules above.
    sed -n '5,/^# =====/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
    case $1 in
        --dry-run) DRY_RUN=1 ;;
        --no-files) WITH_FILES=0 ;;
        --dest) [ $# -ge 2 ] || fail "--dest needs a directory" 2; DEST=$2; shift ;;
        --dest=*) DEST=${1#--dest=} ;;
        --keep) [ $# -ge 2 ] || fail "--keep needs a number" 2; KEEP=$2; shift ;;
        --keep=*) KEEP=${1#--keep=} ;;
        -h|--help) usage; exit 0 ;;
        *) fail "unknown option: $1 (see --help)" 2 ;;
    esac
    shift
done

case $KEEP in
    ''|*[!0-9]*) fail "BACKUP_KEEP/--keep must be a whole number >= 1 (got '$KEEP')" 2 ;;
esac
[ "$KEEP" -ge 1 ] || fail "BACKUP_KEEP/--keep must be >= 1" 2
[ -n "$DEST" ] || fail "BACKUP_DIR/--dest is empty" 2

# ---------------------------------------------------------------- database

DB_MODE=""
DB_URL=""
DB_DESC=""
if [ -n "${BACKUP_PG_DOCKER_SERVICE:-}" ]; then
    [ -n "${POSTGRES_USER:-}" ] && [ -n "${POSTGRES_DB:-}" ] || \
        fail "BACKUP_PG_DOCKER_SERVICE is set but POSTGRES_USER or POSTGRES_DB is not" 2
    DB_MODE=docker
    DB_DESC="docker compose service ${BACKUP_PG_DOCKER_SERVICE}, database ${POSTGRES_DB}"
elif [ -n "${DATABASE_URL:-}" ]; then
    DB_MODE=url
    # SQLAlchemy driver suffixes (postgresql+psycopg2://) are not libpq URIs.
    case $DATABASE_URL in
        postgresql+*://*) DB_URL="postgresql://${DATABASE_URL#*://}" ;;
        postgres://*|postgresql://*) DB_URL=$DATABASE_URL ;;
        *) fail "DATABASE_URL is not a PostgreSQL URL" 2 ;;
    esac
    # Keep the password out of pg_dump's argument list (visible in ps):
    # move it to PGPASSWORD unless it is percent-encoded.
    rest=${DB_URL#*://}
    case $rest in
        *@*)
            creds=${rest%%@*}
            hostpart=${rest#*@}
            case $creds in
                *:*)
                    pass=${creds#*:}
                    case $pass in
                        *%*) ;;
                        *) PGPASSWORD=$pass; export PGPASSWORD
                           DB_URL="postgresql://${creds%%:*}@${hostpart}" ;;
                    esac ;;
            esac
            DB_DESC="${hostpart%%\?*}" ;;
        *) DB_DESC="${rest%%\?*}" ;;
    esac
elif [ -n "${PGHOST:-}" ] && [ -n "${PGDATABASE:-}" ]; then
    DB_MODE=libpq
    DB_DESC="${PGHOST}/${PGDATABASE}"
else
    fail "no database configured: set DATABASE_URL, PGHOST and PGDATABASE, or BACKUP_PG_DOCKER_SERVICE" 2
fi

if [ "$DRY_RUN" -eq 0 ]; then
    if [ "$DB_MODE" = docker ]; then
        command -v docker >/dev/null 2>&1 || fail "docker not found" 2
    else
        command -v pg_dump >/dev/null 2>&1 || fail "pg_dump not found (install the PostgreSQL client)" 2
    fi
fi

# ---------------------------------------------------------------- plan

STAMP=$(date -u +%Y%m%dT%H%M%SZ)
NAME="asm-backup-${STAMP}"
FINAL="${DEST%/}/${NAME}"
WORK="${FINAL}.partial"

ARCHIVE_DIR=${AGENT_RUN_ARCHIVE_DIR:-}
[ -n "$ARCHIVE_DIR" ] || ARCHIVE_DIR="${HOME:-/root}/.aegis/archives"
WORKSPACE_DIR=${AGENT_WORKSPACE_DIR:-/tmp/prowl-workspace}
EVIDENCE_DIR=${AEGIS_EVIDENCE_DIR:-}

run() {
    if [ "$DRY_RUN" -eq 1 ]; then
        say "  would run: $*"
    else
        "$@"
    fi
}

say "backup set: ${FINAL}"
say "database:   ${DB_DESC}"
[ "$DRY_RUN" -eq 1 ] && say "(dry run: nothing is written or deleted)"

if [ "$DRY_RUN" -eq 0 ]; then
    umask 077
    mkdir -p "$DEST"
    [ ! -e "$WORK" ] || fail "${WORK} already exists"
    mkdir "$WORK"
    # Leave no half-written set behind on failure or interrupt.
    trap 'rm -rf "$WORK"' EXIT
    trap 'exit 1' INT TERM HUP
fi

# ---------------------------------------------------------------- dump

say "- database dump -> db.dump"
case $DB_MODE in
    docker)
        if [ "$DRY_RUN" -eq 1 ]; then
            say "  would run: docker compose exec -T ${BACKUP_PG_DOCKER_SERVICE} pg_dump -U ${POSTGRES_USER} -d ${POSTGRES_DB} --format=custom --no-owner > ${WORK}/db.dump"
        else
            docker compose exec -T "$BACKUP_PG_DOCKER_SERVICE" \
                pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --format=custom --no-owner \
                > "$WORK/db.dump" || fail "pg_dump in ${BACKUP_PG_DOCKER_SERVICE} failed"
        fi ;;
    url)
        if [ "$DRY_RUN" -eq 1 ]; then
            say "  would run: pg_dump --format=custom --no-owner --dbname=<DATABASE_URL> --file=${WORK}/db.dump"
        else
            pg_dump --format=custom --no-owner --dbname="$DB_URL" --file="$WORK/db.dump" || fail "pg_dump failed"
        fi ;;
    libpq)
        run pg_dump --format=custom --no-owner --file="$WORK/db.dump" || fail "pg_dump failed" ;;
esac
if [ "$DRY_RUN" -eq 0 ] && [ ! -s "$WORK/db.dump" ]; then
    fail "pg_dump produced an empty file"
fi

# ---------------------------------------------------------------- files

archive_dir() {  # label directory
    label=$1
    dir=$2
    if [ -z "$dir" ]; then
        say "- ${label}: not configured, skipped"
        return 0
    fi
    if [ ! -d "$dir" ]; then
        say "- ${label}: ${dir} does not exist, skipped"
        return 0
    fi
    parent=$(dirname -- "$dir")
    base=$(basename -- "$dir")
    say "- ${label}: ${dir} -> ${label}.tar.gz"
    run tar -czf "$WORK/${label}.tar.gz" -C "$parent" -- "$base" || fail "tar of ${dir} failed"
}

if [ "$WITH_FILES" -eq 1 ]; then
    archive_dir evidence "$EVIDENCE_DIR"
    archive_dir archives "$ARCHIVE_DIR"
    archive_dir workspaces "$WORKSPACE_DIR"
else
    say "- files: skipped (--no-files)"
fi

# ---------------------------------------------------------------- seal

if [ "$DRY_RUN" -eq 0 ]; then
    if command -v sha256sum >/dev/null 2>&1; then
        (cd "$WORK" && sha256sum -- *.dump *.tar.gz 2>/dev/null > SHA256SUMS) || true
    elif command -v shasum >/dev/null 2>&1; then
        (cd "$WORK" && shasum -a 256 -- *.dump *.tar.gz 2>/dev/null > SHA256SUMS) || true
    fi
    mv "$WORK" "$FINAL"
    trap - EXIT
fi
if [ "$DRY_RUN" -eq 1 ]; then say "- would seal ${NAME}"; else say "- sealed ${NAME}"; fi

# ---------------------------------------------------------------- rotate

# Complete sets only (no .partial), oldest first; names sort by time.
SETS=$(find "$DEST" -mindepth 1 -maxdepth 1 -type d -name 'asm-backup-*' ! -name '*.partial' 2>/dev/null | sort)
if [ "$DRY_RUN" -eq 1 ]; then
    # The set this run would add counts too.
    COUNT=$(printf '%s\n' "$SETS" | sed '/^$/d' | wc -l)
    COUNT=$((COUNT + 1))
else
    COUNT=$(printf '%s\n' "$SETS" | sed '/^$/d' | wc -l)
fi
EXCESS=$((COUNT - KEEP))
if [ "$EXCESS" -gt 0 ]; then
    printf '%s\n' "$SETS" | sed '/^$/d' | head -n "$EXCESS" | while IFS= read -r old; do
        say "- rotate: removing ${old}"
        run rm -rf -- "$old"
    done
else
    say "- rotate: ${COUNT} set(s), keeping up to ${KEEP}"
fi
say "done"
