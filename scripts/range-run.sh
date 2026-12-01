#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE=(docker compose -f "${REPO_DIR}/docker/range/docker-compose.yml")

trap '"${COMPOSE[@]}" down --volumes --remove-orphans' EXIT

"${COMPOSE[@]}" up -d --build --force-recreate
python3 -I "${REPO_DIR}/scripts/range_coverage.py" "$@"
