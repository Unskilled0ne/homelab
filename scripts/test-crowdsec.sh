#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CS="${REPO_DIR}/docker/services/crowdsec"
FIXTURES="${REPO_DIR}/detections/crowdsec"
NAME=crowdsec-detection-tests

trap 'docker rm -f "$NAME" >/dev/null 2>&1' EXIT
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" \
    -e DISABLE_ONLINE_API=true \
    -e CROWDSEC_BYPASS_DB_VOLUME_CHECK=true \
    -e COLLECTIONS="crowdsecurity/traefik crowdsecurity/linux crowdsecurity/http-cve crowdsecurity/whitelist-good-actors" \
    -v "${CS}/parsers/shadowpot-logs.yaml:/etc/crowdsec/parsers/s01-parse/shadowpot-logs.yaml:ro" \
    -v "${CS}/scenarios/shadowpot-touch.yaml:/etc/crowdsec/scenarios/shadowpot-touch.yaml:ro" \
    -v "${CS}/profiles.yaml:/etc/crowdsec/profiles.yaml:ro" \
    -v "${CS}/notifications/http.yaml:/etc/crowdsec/notifications/http.yaml:ro" \
    -v "${FIXTURES}:/fixtures:ro" \
    crowdsecurity/crowdsec:v1.8.2 >/dev/null

for _ in $(seq 1 60); do
    docker exec "$NAME" cscli lapi status >/dev/null 2>&1 && break
    sleep 3
done

explain() { docker exec "$NAME" cscli explain --file "/fixtures/$1" --type shadowpot 2>&1; }

# Capture before matching: with pipefail, `explain | grep -q` fails whenever
# grep exits on the match while docker exec is still writing (SIGPIPE).
public="$(explain shadowpot-public.json)"
lan="$(explain shadowpot-lan.json)"

failed=0
if grep -q '🟢 homelab/shadowpot-touch' <<<"$public"; then
    echo "PASS  public honeypot interaction triggers homelab/shadowpot-touch"
else
    echo "FAIL  public honeypot interaction did not trigger homelab/shadowpot-touch"; failed=1
fi
if grep -q 'ignored by whitelist' <<<"$lan"; then
    echo "PASS  private source is whitelisted"
else
    echo "FAIL  private source was not whitelisted"; failed=1
fi
exit "$failed"
