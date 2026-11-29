#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="/home/unskilledone/homelab"
BRANCH="${GITOPS_BRANCH:-main}"
DRY_RUN=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run|--validate)
            DRY_RUN=1
            shift
            ;;
        --branch)
            BRANCH="$2"
            shift 2
            ;;
        *)
            echo "Usage: $0 [--dry-run|--validate] [--branch <name>]" >&2
            exit 1
            ;;
    esac
done

echo "[*] GitOps Reconciler: Target Repository -> ${REPO_DIR} (${BRANCH})"

# Verify git repository
if [ ! -d "${REPO_DIR}/.git" ]; then
    echo "[-] Error: ${REPO_DIR} is not a valid git repository" >&2
    exit 1
fi

COMPOSE_STACKS=(
    "docker/services/docker-compose.yml"
    "docker/monitoring/docker-compose.yml"
    "docker/ai/docker-compose.yml"
    "docker/security/docker-compose.yml"
)

validate_compose_files() {
    echo "[+] Validating Compose stack declarations..."
    local failed=0
    for stack in "${COMPOSE_STACKS[@]}"; do
        local stack_path="${REPO_DIR}/${stack}"
        if [ -f "$stack_path" ]; then
            if ! docker compose -f "$stack_path" config --quiet 2>/dev/null; then
                echo "[-] Validation FAILED: ${stack}" >&2
                failed=1
            else
                echo "    ✔ Valid: ${stack}"
            fi
        fi
    done
    return $failed
}

if [ "$DRY_RUN" -eq 1 ]; then
    echo "[+] Running dry-run validation..."
    validate_compose_files
    echo "[+] Validation completed successfully. No changes applied."
    exit 0
fi

# Fetch remote updates
echo "[+] Fetching remote state from origin/${BRANCH}..."
git -C "$REPO_DIR" fetch origin "$BRANCH" --quiet

LOCAL_HASH=$(git -C "$REPO_DIR" rev-parse HEAD)
REMOTE_HASH=$(git -C "$REPO_DIR" rev-parse "origin/${BRANCH}")

if [ "$LOCAL_HASH" = "$REMOTE_HASH" ]; then
    echo "[+] System in sync with origin/${BRANCH} (${LOCAL_HASH:0:8}). No action required."
    exit 0
fi

echo "[*] Drift detected: Local (${LOCAL_HASH:0:8}) -> Remote (${REMOTE_HASH:0:8})"

# Fast-forward pull
echo "[+] Merging upstream updates (fast-forward only)..."
if ! git -C "$REPO_DIR" merge --ff-only "origin/${BRANCH}"; then
    echo "[-] Error: Fast-forward merge failed. Local changes or conflict detected." >&2
    exit 1
fi

# Pre-deployment validation
if ! validate_compose_files; then
    echo "[-] Pre-flight validation failed on new commit! Aborting container rollout." >&2
    git -C "$REPO_DIR" reset --hard "$LOCAL_HASH"
    exit 1
fi

# Decrypt updated secrets if SOPS key is present
if [ -f "${REPO_DIR}/secrets.enc.env" ] && [ -f ~/.config/sops/age/keys.txt ]; then
    echo "[+] Reconciling encrypted secrets via SOPS + Age..."
    SOPS_AGE_KEY_FILE=~/.config/sops/age/keys.txt sops --decrypt "${REPO_DIR}/secrets.enc.env" > "${REPO_DIR}/.env" || true
    chmod 600 "${REPO_DIR}/.env" 2>/dev/null || true
fi

# Rolling update of changed stacks
echo "[+] Reconciling running containers with declarative state..."
for stack in "${COMPOSE_STACKS[@]}"; do
    local_stack="${REPO_DIR}/${stack}"
    if [ -f "$local_stack" ]; then
        echo "    [*] Updating stack: ${stack}"
        docker compose -f "$local_stack" up -d --remove-orphans
    fi
done

# Post-deployment health verification
echo "[+] Running post-deployment health checks..."
sleep 3
ENDPOINTS=("http://127.0.0.1:8080/ping" "http://127.0.0.1:3005" "http://127.0.0.1:8082/api/v1/executions")
ALL_HEALTHY=1

for ep in "${ENDPOINTS[@]}"; do
    if curl -fsS -m 5 "$ep" >/dev/null 2>&1; then
        echo "    ✔ Healthcheck passed: ${ep}"
    else
        echo "    ⚠ Healthcheck warning: ${ep} returned non-200"
        ALL_HEALTHY=0
    fi
done

if [ "$ALL_HEALTHY" -eq 1 ]; then
    echo "[+] GitOps sync completed successfully at $(date)."
else
    echo "[!] GitOps sync applied with warnings. Inspect container logs."
fi
