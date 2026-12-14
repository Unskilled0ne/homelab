#!/usr/bin/env bash
# Copy the compiled Sigma rules from a detection-forge checkout into the Wazuh config,
# stamped with the commit they came from. Run `forge test` there first.
set -euo pipefail

FORGE_DIR="${FORGE_DIR:-$HOME/Desktop/Herman/defense-stack/detection-forge}"
DEST="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/docker/security/wazuh-docker/single-node/config/wazuh_rules/sigma_shadowpot_rules.xml"
SRC="$FORGE_DIR/dist/shadowpot_sigma_rules.xml"

[[ -s "$SRC" ]] || { echo "missing $SRC; run forge compile" >&2; exit 1; }
if ! git -C "$FORGE_DIR" diff --quiet -- dist ids; then
    echo "detection-forge has uncommitted compiled output; commit it first" >&2
    exit 1
fi
commit="$(git -C "$FORGE_DIR" rev-parse --short=12 HEAD)"
{
    echo "<!-- detection-forge $commit: do not edit, run scripts/sync-sigma-rules.sh -->"
    cat "$SRC"
} > "$DEST"
echo "synced $(grep -c '<rule id=' "$DEST") rules from detection-forge $commit"
