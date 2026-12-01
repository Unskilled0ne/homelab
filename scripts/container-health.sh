#!/usr/bin/env bash
set -euo pipefail

TEXTFILE_DIR="${HOMELAB_STATE:-$HOME/.local/state/homelab}/textfile"
OUT="${TEXTFILE_DIR}/containers.prom"
IGNORE_PROJECTS="${IGNORE_PROJECTS:-ai}"

mkdir -p "$TEXTFILE_DIR"
tmp="$(mktemp "${OUT}.XXXXXX")"
trap 'rm -f "$tmp"' EXIT

{
    echo "# HELP homelab_container_running Whether a compose-managed container is running."
    echo "# TYPE homelab_container_running gauge"
    echo "# HELP homelab_container_health Docker health status of a compose-managed container."
    echo "# TYPE homelab_container_health gauge"

    docker ps -a --filter label=com.docker.compose.project --format '{{.ID}}' |
        xargs -r docker inspect --format \
            '{{.Name}} {{index .Config.Labels "com.docker.compose.project"}} {{.State.Running}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' |
        while read -r name project running health; do
            name="${name#/}"
            [[ " ${IGNORE_PROJECTS} " == *" ${project} "* ]] && continue
            labels="container=\"${name}\",project=\"${project}\""
            echo "homelab_container_running{${labels}} $([[ "$running" == true ]] && echo 1 || echo 0)"
            for state in healthy unhealthy starting none; do
                echo "homelab_container_health{${labels},state=\"${state}\"} $([[ "$health" == "$state" ]] && echo 1 || echo 0)"
            done
        done

    echo "# HELP homelab_container_health_last_run_timestamp_seconds Last time the exporter ran."
    echo "# TYPE homelab_container_health_last_run_timestamp_seconds gauge"
    echo "homelab_container_health_last_run_timestamp_seconds $(date +%s)"
} >"$tmp"

chmod 644 "$tmp"
mv -f "$tmp" "$OUT"
