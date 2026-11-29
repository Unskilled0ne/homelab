#!/usr/bin/env bash
set -euo pipefail

RESTIC_REPO="${RESTIC_REPO:-/mnt/data/backups}"
RESTIC_PASSWORD_FILE="${RESTIC_PASSWORD_FILE:-/home/unskilledone/.config/restic/password}"
HEALTHCHECK_URL="${HEALTHCHECK_URL:-}"

if [ ! -f "$RESTIC_PASSWORD_FILE" ]; then
    echo "[-] Error: Password file $RESTIC_PASSWORD_FILE not found" >&2
    exit 1
fi

send_heartbeat() {
    local status="$1"
    if [ -n "$HEALTHCHECK_URL" ]; then
        if [ "$status" = "start" ]; then
            curl -fsS -m 10 --retry 3 "${HEALTHCHECK_URL}/start" >/dev/null 2>&1 || true
        elif [ "$status" = "success" ]; then
            curl -fsS -m 10 --retry 3 "${HEALTHCHECK_URL}" >/dev/null 2>&1 || true
        elif [ "$status" = "fail" ]; then
            curl -fsS -m 10 --retry 3 "${HEALTHCHECK_URL}/fail" >/dev/null 2>&1 || true
        fi
    fi
}

send_heartbeat "start"
trap 'send_heartbeat "fail"' ERR

echo "[+] Starting homelab and project backup at $(date)..."

/usr/bin/restic -r "$RESTIC_REPO" \
    --password-file "$RESTIC_PASSWORD_FILE" \
    backup \
    /home/unskilledone/homelab \
    /home/unskilledone/Desktop/Herman \
    /home/unskilledone/.ssh \
    /home/unskilledone/.gitconfig \
    /home/unskilledone/.config/sops/age \
    --exclude-caches \
    --exclude='**/venv/**' \
    --exclude='**/.venv/**' \
    --exclude='**/__pycache__/**' \
    --exclude='**/*.pyc' \
    --exclude='**/node_modules/**' \
    --exclude='**/.git/objects/**' \
    --exclude='**/wazuh_indexer_ssl_certs/**' \
    --tag "automated-daily"

echo "[+] Pruning snapshots older than 30 days..."
/usr/bin/restic -r "$RESTIC_REPO" \
    --password-file "$RESTIC_PASSWORD_FILE" \
    forget --keep-daily 7 --keep-weekly 4 --keep-monthly 6 --prune || true

echo "[+] Verifying repository integrity..."
/usr/bin/restic -r "$RESTIC_REPO" \
    --password-file "$RESTIC_PASSWORD_FILE" \
    check --read-data-subset=1%

# Optional secondary replication to remote target (S3 / Backblaze B2 / Rclone)
if [ -n "${RESTIC_OFFSITE_REPO:-}" ]; then
    echo "[+] Replicating snapshot to offsite destination: ${RESTIC_OFFSITE_REPO}..."
    /usr/bin/restic -r "$RESTIC_REPO" \
        --password-file "$RESTIC_PASSWORD_FILE" \
        copy --repo2 "${RESTIC_OFFSITE_REPO}" --password-file2 "${RESTIC_OFFSITE_PASSWORD_FILE:-$RESTIC_PASSWORD_FILE}" || true
fi

echo "[+] Backup and verification successfully completed at $(date)"
send_heartbeat "success"
