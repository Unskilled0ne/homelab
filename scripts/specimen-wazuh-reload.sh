#!/usr/bin/env bash
# Push Specimen's malware hash list into the Wazuh manager and restart it so
# analysisd recompiles the CDB list. Called by Specimen after a batch changes the list.
set -euo pipefail

MANAGER="${WAZUH_MANAGER_CONTAINER:-single-node-wazuh.manager-1}"
LIST="${SPECIMEN_WAZUH_LIST:-$HOME/.local/state/homelab/specimen/wazuh/specimen-malware}"
DEST=/var/ossec/etc/lists/specimen/specimen-malware

[[ -s "$LIST" ]] || { echo "no list at $LIST" >&2; exit 1; }
# Every line must be a SHA-256 key: never push anything else into the manager.
if grep -qvE '^[0-9a-f]{64}:[A-Za-z0-9 ._/-]*$' "$LIST"; then
    echo "refusing $LIST: unexpected line format" >&2
    exit 1
fi

docker exec "$MANAGER" mkdir -p "$(dirname "$DEST")"
docker cp "$LIST" "$MANAGER:$DEST.new"
docker exec "$MANAGER" sh -c "chown wazuh:wazuh '$DEST.new' && chmod 0640 '$DEST.new' && mv '$DEST.new' '$DEST'"
docker exec "$MANAGER" /var/ossec/bin/wazuh-control restart >/dev/null
echo "pushed $(wc -l < "$LIST") hashes to $MANAGER"
