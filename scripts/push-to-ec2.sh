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

SERVER_SCRIPT="$(dirname "${BASH_SOURCE[0]}")/update-server.sh"

echo "Deploying $DEPLOY_REF to $SSH_USER@$EC2_IP:$APP_DIR"

ssh "${SSH_OPTS[@]}" "$SSH_USER@$EC2_IP" bash -s -- "$APP_DIR" "$DEPLOY_REF" "$DEPLOY_EXPECTED_SHA" < "$SERVER_SCRIPT"
