#!/bin/bash
# Deploy one tested branch to the standalone production host.
set -euo pipefail

EC2_IP="${1:-}"
KEY_FILE="${2:-${HOME}/.ssh/id_rsa}"
APP_DIR="${APP_DIR:-/opt/asm}"
SSH_USER="${SSH_USER:-ubuntu}"
DEPLOY_REF="${DEPLOY_REF:-main}"
DEPLOY_EXPECTED_SHA="${DEPLOY_EXPECTED_SHA:-}"

if [ -z "$EC2_IP" ]; then
  echo "Usage: $0 <EC2_IP> [path/to/key.pem]"
  exit 1
fi
if [[ ! "$DEPLOY_REF" =~ ^[A-Za-z0-9][A-Za-z0-9._/-]*$ ]]; then
  echo "DEPLOY_REF must be a branch name without shell metacharacters." >&2
  exit 1
fi
if [ -n "$DEPLOY_EXPECTED_SHA" ] && [[ ! "$DEPLOY_EXPECTED_SHA" =~ ^[0-9a-f]{40}$ ]]; then
  echo "DEPLOY_EXPECTED_SHA must be a full lowercase commit SHA." >&2
  exit 1
fi

SSH_OPTS=(-o StrictHostKeyChecking=no -o ConnectTimeout=10)
[ -f "$KEY_FILE" ] && SSH_OPTS+=(-i "$KEY_FILE")

echo "Deploying $DEPLOY_REF to $SSH_USER@$EC2_IP:$APP_DIR"

ssh "${SSH_OPTS[@]}" "$SSH_USER@$EC2_IP" bash -s -- "$APP_DIR" "$DEPLOY_REF" "$DEPLOY_EXPECTED_SHA" <<'REMOTE'
set -euo pipefail
app_dir="$1"
deploy_ref="$2"
expected_sha="$3"
cd "$app_dir"

if [ -n "$(git status --porcelain)" ]; then
  echo "Production checkout has uncommitted changes; refusing deployment." >&2
  exit 1
fi

# docker compose with the optional Ghidra overlay when .env configures it (both
# GHIDRA_RUNNER_TOKEN and a 64-hex GHIDRA_SHA256) and the checkout has the file.
# Evaluated per call so a rollback to an older revision uses that revision's files.
dc() {
  local files=(-f docker-compose.yml)
  if [ -f docker-compose.ghidra.yml ] \
    && grep -Eq '^GHIDRA_RUNNER_TOKEN=.+' .env 2>/dev/null \
    && grep -Eq '^GHIDRA_SHA256=[0-9a-fA-F]{64}$' .env 2>/dev/null; then
    files+=(-f docker-compose.ghidra.yml)
  fi
  # Optional local decision model for triage (docker-compose.triage.yml).
  if [ -f docker-compose.triage.yml ] \
    && grep -Eqi '^AGENT_TRIAGE_OVERLAY=(1|true|yes)$' .env 2>/dev/null; then
    files+=(-f docker-compose.triage.yml)
  fi
  # Optional world-model sidecar (docker-compose.jepa.yml).
  if [ -f docker-compose.jepa.yml ] \
    && grep -Eqi '^AGENT_JEPA_OVERLAY=(1|true|yes)$' .env 2>/dev/null; then
    files+=(-f docker-compose.jepa.yml)
  fi
  sudo docker compose "${files[@]}" "$@"
}

previous_ref="$(git rev-parse HEAD)"
previous_branch="$(git branch --show-current)"
deployment_started=0

rollback() {
  status=$?
  if [ "$status" -eq 0 ] || [ "$deployment_started" -eq 0 ]; then
    return
  fi
  trap - EXIT
  echo "Deployment failed; restoring $previous_ref" >&2
  git switch "$previous_branch"
  git reset --hard "$previous_ref"
  mapfile -t available < <(dc config --services)
  build_services=()
  run_services=()
  for service in backend scanner intel-refresher severity-worker frontend aegis-oracle probe-egress probe-runner ghidra-runner; do
    if printf '%s\n' "${available[@]}" | grep -qx "$service"; then
      build_services+=("$service")
    fi
  done
  for service in probe-egress probe-runner oast-worker backend scanner scheduler autonomy-worker intel-refresher severity-worker frontend aegis-oracle neo4j nginx ghidra-runner; do
    if printf '%s\n' "${available[@]}" | grep -qx "$service"; then
      run_services+=("$service")
    fi
  done
  if ! printf '%s\n' "${available[@]}" | grep -qx severity-worker; then
    sudo docker rm -f asm_severity_worker 2>/dev/null || true
  fi
  dc build "${build_services[@]}"
  dc up -d "${run_services[@]}"
  # Nginx resolves Compose service names when its configuration is loaded.
  # Reload it after upstream containers are replaced so it does not retain a
  # stale backend/frontend address during rollback.
  if printf '%s\n' "${available[@]}" | grep -qx nginx; then
    dc restart nginx
  fi
  if sudo systemctl list-unit-files asm-interceptor-worker.service --no-legend 2>/dev/null | grep -q asm-interceptor-worker; then
    sudo systemctl restart asm-interceptor-browser.service asm-interceptor-worker.service
  fi
  exit "$status"
}
trap rollback EXIT

echo "[1/7] Fetching and selecting the deployment revision"
git fetch origin "$deploy_ref"
fetched_ref="$(git rev-parse FETCH_HEAD)"
if [ -n "$expected_sha" ] && [ "$fetched_ref" != "$expected_sha" ]; then
  echo "The requested branch moved after validation; refusing unvalidated revision $fetched_ref." >&2
  exit 1
fi
git switch "$deploy_ref"
git merge --ff-only "origin/$deploy_ref"
deployed_ref="$(git rev-parse HEAD)"
deployment_started=1

# The probe sandbox runs by default and refuses to start without its tokens.
ensure_secret() {
  if ! grep -Eq "^$1=.{24,}" .env 2>/dev/null; then
    sed -i "/^$1=/d" .env 2>/dev/null || true
    echo "$1=$(openssl rand -hex 24)" >> .env
    echo "Generated $1 in .env"
  fi
}
ensure_secret AGENT_PROBE_RUNNER_TOKEN
ensure_secret PROBE_RUNNER_TOKEN

echo "[2/7] Validating Compose"
dc config --quiet

echo "[3/7] Backing up Postgres"
mkdir -p backups
backup="backups/pre-deploy-$(date -u +%Y%m%dT%H%M%SZ)-${previous_ref:0:12}.sql.gz"
sudo docker exec asm_database sh -c 'pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB"' | gzip > "$backup"
find backups -type f -name 'pre-deploy-*.sql.gz' -mtime +14 -delete

echo "[4/7] Building images"
# scanner, scheduler and autonomy-worker share SCANNER_IMAGE; build it once.
optional_services=()
# Overlay services started from a pulled image (nothing to build).
pulled_services=()
configured_services="$(dc config --services)"
if grep -qx ghidra-runner <<<"$configured_services"; then
  optional_services+=(ghidra-runner)
  echo "Ghidra overlay enabled"
fi
if grep -qx triage <<<"$configured_services"; then
  pulled_services+=(triage-model-fetch triage)
  echo "Triage decision-model overlay enabled"
fi
if grep -qx jepa <<<"$configured_services"; then
  optional_services+=(jepa)
  echo "JEPA world-model overlay enabled"
fi
dc build backend scanner intel-refresher severity-worker frontend aegis-oracle probe-egress probe-runner "${optional_services[@]}"

echo "[5/7] Starting services"
dc stop autonomy-worker
dc up -d probe-egress probe-runner oast-worker backend scanner scheduler intel-refresher severity-worker frontend aegis-oracle neo4j nginx "${optional_services[@]}" "${pulled_services[@]}"
# Re-resolve backend and frontend service names after Compose recreates them.
dc restart nginx

echo "[6/7] Running additive migrations"
sudo docker exec -e PYTHONPATH=/app asm_backend python /app/scripts/apply_agent_ledger_migration.py
sudo docker exec asm_backend python scripts/migrate_add_oracle_columns.py --backfill 2>/dev/null || true
sudo docker exec asm_backend python scripts/migrate_agent_knowledge_embeddings.py
sudo docker exec asm_backend python scripts/migrate_commoncrawl_enum.py
# Strip NUL characters from finding metadata; a single \u0000 stalls every
# JSON query on Postgres 15 (it blocked the severity worker). Idempotent.
sudo docker exec asm_backend python scripts/scrub_nul_metadata.py
dc up -d autonomy-worker

# A host Interceptor worker imports the checked-out backend package. Restart it
# after the checkout changes so its runtime contract matches the API revision.
if sudo systemctl list-unit-files asm-interceptor-worker.service --no-legend 2>/dev/null | grep -q asm-interceptor-worker; then
  sudo systemctl restart asm-interceptor-browser.service asm-interceptor-worker.service
fi

echo "[7/7] Running production gates"
if ! dc ps --status running --services | grep -qx autonomy-worker; then
  echo "Autonomy worker did not start after the database migration" >&2
  exit 1
fi
for attempt in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:8000/health >/dev/null; then
    break
  fi
  if [ "$attempt" -eq 30 ]; then
    echo "Backend health check failed" >&2
    exit 1
  fi
  sleep 2
done
sudo docker exec asm_backend python /app/scripts/check_interactsh.py --live --timeout 30
if sudo systemctl list-unit-files asm-interceptor-worker.service --no-legend 2>/dev/null | grep -q asm-interceptor-worker; then
  for attempt in $(seq 1 30); do
    if sudo docker exec asm_backend python -c \
      'from app.services.recon_jobs_service import online_kinds; raise SystemExit(0 if "ubuntu" in online_kinds() else 1)'; then
      break
    fi
    if [ "$attempt" -eq 30 ]; then
      sudo journalctl -u asm-interceptor-browser.service -u asm-interceptor-worker.service -n 100 --no-pager >&2
      echo "Interceptor worker failed its deployment readiness gate" >&2
      exit 1
    fi
    sleep 2
  done
fi
unhealthy="$(dc ps --format json | python3 -c '
import json, sys
bad=[]
for line in sys.stdin:
    row=json.loads(line)
    if row.get("State") != "running" or row.get("Health") == "unhealthy":
        bad.append(row.get("Service"))
print(",".join(filter(None, bad)))
')"
if [ -n "$unhealthy" ]; then
  echo "Unhealthy services: $unhealthy" >&2
  exit 1
fi

trap - EXIT
echo "Deployment complete: $deployed_ref"
REMOTE
