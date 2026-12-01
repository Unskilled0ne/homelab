#!/usr/bin/env bash
set -euo pipefail

export RESTIC_REPOSITORY="${RESTIC_REPOSITORY:-${RESTIC_REPO:-/mnt/data/backups}}"
export RESTIC_PASSWORD_FILE="${RESTIC_PASSWORD_FILE:-$HOME/.config/restic/password}"
HEALTHCHECK_URL="${HEALTHCHECK_URL:-}"
TEXTFILE_DIR="${HOMELAB_STATE:-$HOME/.local/state/homelab}/textfile"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

BACKUP_PATHS=(
    "$REPO_DIR"
    "$HOME/Desktop/Herman"
    "$HOME/.ssh"
    "$HOME/.gitconfig"
    "$HOME/.config/sops/age"
    "$HOME/.config/restic"
    "$HOME/.config/systemd/user"
)

started_at="$(date +%s)"
offsite_rc=""

ping_healthcheck() {
    [[ -n "$HEALTHCHECK_URL" ]] || return 0
    curl -fsS -m 10 --retry 3 -o /dev/null "${HEALTHCHECK_URL}${1:+/$1}" || true
}

write_metrics() {
    local rc="$1" prom="${TEXTFILE_DIR}/backup.prom" tmp last_success
    mkdir -p "$TEXTFILE_DIR"
    last_success="$(awk '/^homelab_backup_last_success_timestamp_seconds /{print $2}' "$prom" 2>/dev/null || true)"
    [[ "$rc" -eq 0 ]] && last_success="$(date +%s)"
    tmp="$(mktemp "${prom}.XXXXXX")"
    {
        echo "# TYPE homelab_backup_last_exit_code gauge"
        echo "homelab_backup_last_exit_code ${rc}"
        echo "# TYPE homelab_backup_last_run_timestamp_seconds gauge"
        echo "homelab_backup_last_run_timestamp_seconds $(date +%s)"
        echo "# TYPE homelab_backup_duration_seconds gauge"
        echo "homelab_backup_duration_seconds $(( $(date +%s) - started_at ))"
        if [[ -n "$last_success" ]]; then
            echo "# TYPE homelab_backup_last_success_timestamp_seconds gauge"
            echo "homelab_backup_last_success_timestamp_seconds ${last_success}"
        fi
        if [[ -n "$offsite_rc" ]]; then
            echo "# TYPE homelab_backup_offsite_last_exit_code gauge"
            echo "homelab_backup_offsite_last_exit_code ${offsite_rc}"
        fi
    } >"$tmp"
    chmod 644 "$tmp"
    mv -f "$tmp" "$prom"
}

on_exit() {
    local rc=$?
    write_metrics "$rc" || true
    if [[ "$rc" -eq 0 ]]; then ping_healthcheck; else ping_healthcheck fail; fi
}

[[ -f "$RESTIC_PASSWORD_FILE" ]] || { echo "[-] Password file $RESTIC_PASSWORD_FILE not found" >&2; exit 1; }

trap on_exit EXIT
ping_healthcheck start

existing=()
for p in "${BACKUP_PATHS[@]}"; do
    [[ -e "$p" ]] && existing+=("$p")
done

echo "[+] Backup started $(date -Is)"
restic backup "${existing[@]}" \
    --exclude-caches \
    --exclude='**/venv' \
    --exclude='**/.venv' \
    --exclude='**/__pycache__' \
    --exclude='**/node_modules' \
    --exclude='**/wazuh_indexer_ssl_certs' \
    --tag automated-daily

echo "[+] Applying retention policy"
restic forget --tag automated-daily --keep-daily 7 --keep-weekly 4 --keep-monthly 6 --prune

echo "[+] Verifying repository"
restic check --read-data-subset=1%

if [[ -n "${RESTIC_OFFSITE_REPO:-}" ]]; then
    echo "[+] Copying snapshots to offsite repository"
    offsite_rc=0
    restic -r "$RESTIC_OFFSITE_REPO" \
        --password-file "${RESTIC_OFFSITE_PASSWORD_FILE:-$RESTIC_PASSWORD_FILE}" \
        copy --from-repo "$RESTIC_REPOSITORY" --from-password-file "$RESTIC_PASSWORD_FILE" \
        || offsite_rc=$?
    restic -r "$RESTIC_OFFSITE_REPO" \
        --password-file "${RESTIC_OFFSITE_PASSWORD_FILE:-$RESTIC_PASSWORD_FILE}" \
        forget --tag automated-daily --keep-daily 7 --keep-weekly 4 --keep-monthly 12 --prune \
        || offsite_rc=$?
fi

echo "[+] Backup completed $(date -Is)"
