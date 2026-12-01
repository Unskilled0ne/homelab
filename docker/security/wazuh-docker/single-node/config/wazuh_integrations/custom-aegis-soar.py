#!/usr/bin/env python3
"""Wazuh integration: POST the alert JSON to hook_url (Aegis-SOAR, Herald).

Wazuh invokes this as: <integration> <alert_file> <api_key> <hook_url>
"""

import json
import os
import sys
import time
import urllib.error
import urllib.request

LOG_FILE = "/var/ossec/logs/integrations.log"
TOKEN_FILE = "/var/ossec/etc/aegis-soar/token"
RETRIES = 3
NAME = os.path.splitext(os.path.basename(sys.argv[0]))[0]


def log(message):
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as handle:
            handle.write(f"{time.strftime('%Y-%m-%dT%H:%M:%S')} {NAME}: {message}\n")
    except OSError:
        pass


def post(url, api_key, alert):
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    request = urllib.request.Request(url, data=json.dumps(alert).encode(), headers=headers, method="POST")
    with urllib.request.urlopen(request, timeout=30) as response:
        return response.status


def main(argv):
    if len(argv) < 4:
        log(f"expected <alert_file> <api_key> <hook_url>, got {len(argv) - 1} args")
        return 2
    alert_file, api_key, hook_url = argv[1], argv[2], argv[3]
    if not api_key:
        try:
            with open(TOKEN_FILE, encoding="utf-8") as handle:
                api_key = handle.read().strip()
        except OSError:
            log(f"no api_key argument and {TOKEN_FILE} unreadable; sending unauthenticated")

    with open(alert_file, encoding="utf-8") as handle:
        alert = json.load(handle)

    rule = alert.get("rule", {})
    for attempt in range(1, RETRIES + 1):
        try:
            status = post(hook_url, api_key, alert)
            log(f"rule {rule.get('id')} level {rule.get('level')} -> HTTP {status}")
            return 0
        except (urllib.error.URLError, TimeoutError) as error:
            log(f"attempt {attempt}/{RETRIES} for rule {rule.get('id')} failed: {error}")
            time.sleep(2 * attempt)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
