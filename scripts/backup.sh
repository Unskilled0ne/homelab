#!/usr/bin/env bash
set -euo pipefail

export RESTIC_REPOSITORY="${RESTIC_REPOSITORY:-${RESTIC_REPO:-/mnt/data/backups}}"
export RESTIC_PASSWORD_FILE="${RESTIC_PASSWORD_FILE:-$HOME/.config/restic/password}"
HEALTHCHECK_URL="${HEALTHCHECK_URL:-}"
HERALD_URL="${HERALD_URL:-http://127.0.0.1:9095/event}"
TEXTFILE_DIR="${HOMELAB_STATE:-$HOME/.local/state/homelab}/textfile"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

DUMP_DIR="${HOMELAB_STATE:-$HOME/.local/state/homelab}/dumps"

BACKUP_PATHS=(
    "$REPO_DIR"
    "$HOME/Desktop/Herman"
    "$HOME/.ssh"
    "$HOME/.gitconfig"
    "$HOME/.config/sops/age"
    "$HOME/.config/restic"
    "$HOME/.config/systemd/user"
    "$DUMP_DIR"
)

dump_databases() {
    # Lernie's Postgres lives in a Docker volume, so dump it to a backed-up
    # path. No-op when the container isn't running (e.g. before deploy).
    mkdir -p "$DUMP_DIR"
    if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx lernie-postgres; then
        echo "[+] Dumping lernie Postgres"
        if docker exec lernie-postgres pg_dump -U lernie -d lernie > "$DUMP_DIR/lernie.sql.tmp" 2>/dev/null; then
            mv -f "$DUMP_DIR/lernie.sql.tmp" "$DUMP_DIR/lernie.sql"
        else
            echo "[-] lernie dump failed" >&2
            rm -f "$DUMP_DIR/lernie.sql.tmp"
        fi
    fi
}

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

notify_herald() {
    local rc="$1" title level=success
    if [[ "$rc" -eq 0 ]]; then
        title="Estus flask refilled"
    else
        title="The flask is empty: backup failed (exit ${rc})"
        level=failure
    fi
    [[ -n "$offsite_rc" && "$offsite_rc" -ne 0 ]] && { title+=", offsite copy failed"; level=failure; }
    jq -nc --arg title "$title" --arg level "$level" --arg host "$(uname -n)" \
        --arg duration "$(( $(date +%s) - started_at ))s" --arg offsite "${offsite_rc:-not configured}" \
        '{channel: "estus-flask", title: $title, level: $level,
          fields: {Host: $host, Duration: $duration, Offsite: $offsite}}' \
        | curl -fsS -m 10 -o /dev/null -H 'Content-Type: application/json' --data-binary @- "$HERALD_URL" || true
}

on_exit() {
    local rc=$?
    write_metrics "$rc" || true
    notify_herald "$rc"
    if [[ "$rc" -eq 0 ]]; then ping_healthcheck; else ping_healthcheck fail; fi
}

[[ -f "$RESTIC_PASSWORD_FILE" ]] || { echo "[-] Password file $RESTIC_PASSWORD_FILE not found" >&2; exit 1; }

trap on_exit EXIT
ping_healthcheck start

echo "[+] Backup started $(date -Is)"
dump_databases

existing=()
for p in "${BACKUP_PATHS[@]}"; do
    [[ -e "$p" ]] && existing+=("$p")
done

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
