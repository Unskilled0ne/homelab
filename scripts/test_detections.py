#!/usr/bin/env python3
"""Replay sample events through a throwaway Wazuh manager and assert which rule fires.

Log-based cases (detections/tests) go through wazuh-logtest. File integrity cases
(detections/fim) cannot: logtest does not run the FIM decoder, so those write a real
file into a directory the manager itself monitors and read the alert it produces.
"""

import argparse
import json
import pathlib
import re
import subprocess
import sys
import time

import yaml

REPO = pathlib.Path(__file__).resolve().parent.parent
RULES_DIR = REPO / "docker/security/wazuh-docker/single-node/config/wazuh_rules"
TESTS_DIR = REPO / "detections/tests"
FIM_DIR = REPO / "detections/fim"
LISTS_DIR = REPO / "detections/lists"
FIM_PATH = "/srv/fim-test"
ALERTS = "/var/ossec/logs/alerts/alerts.json"
OSSEC_CONF = "/var/ossec/etc/ossec.conf"
IMAGE = "wazuh/wazuh-manager:4.14.11"
CONTAINER = "wazuh-detection-tests"
SOCKET = "/var/ossec/queue/sockets/logtest"


def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], check=False, text=True, capture_output=True, **kwargs)


def wait_for_socket():
    for _ in range(60):
        if docker("exec", CONTAINER, "test", "-S", SOCKET).returncode == 0:
            return
        time.sleep(2)
    print(docker("logs", "--tail", "40", CONTAINER).stdout)
    sys.exit("wazuh-logtest socket never came up")


def fim_started_count():
    result = docker("exec", CONTAINER, "grep", "-c", "Real-time file integrity monitoring started",
                    "/var/ossec/logs/ossec.log")
    return int(result.stdout.strip() or 0)


def start_manager(lists, fim):
    docker("rm", "-f", CONTAINER)
    mounts = []
    for rule_file in sorted(RULES_DIR.glob("*.xml")):
        mounts += ["-v", f"{rule_file}:/wazuh-config-mount/etc/rules/{rule_file.name}:ro"]
    for list_file in lists:
        rel = list_file.relative_to(LISTS_DIR)
        mounts += ["-v", f"{list_file}:/wazuh-config-mount/etc/lists/{rel}:ro"]
    result = docker("run", "-d", "--name", CONTAINER, "--network", "none", *mounts, IMAGE)
    if result.returncode != 0:
        sys.exit(f"failed to start {IMAGE}: {result.stderr.strip()}")
    wait_for_socket()
    if not lists and not fim:
        return
    # Register the lists and a monitored directory, then restart so both load.
    entries = "".join(f"\\n    <list>etc/lists/{f.relative_to(LISTS_DIR)}</list>" for f in lists)
    script = (
        f"sed -i 's#<list>etc/lists/audit-keys</list>#&{entries}#' {OSSEC_CONF} && "
        f"sed -i '0,/<syscheck>/s##<syscheck>\\n    <directories realtime=\"yes\" check_all=\"yes\">{FIM_PATH}</directories>#'"
        f" {OSSEC_CONF} && mkdir -p {FIM_PATH}"
    )
    if docker("exec", CONTAINER, "sh", "-c", script).returncode != 0:
        sys.exit("could not configure lists and FIM in the test manager")
    before = fim_started_count()
    docker("exec", CONTAINER, "/var/ossec/bin/wazuh-control", "restart")
    for _ in range(90):
        if fim_started_count() > before:
            break
        time.sleep(2)
    else:
        sys.exit("FIM never restarted in the test manager")
    wait_for_socket()


def run_case(case):
    expected = f"{case['expect_rule']}:{case['expect_level']}:json"
    result = docker(
        "exec", "-i", CONTAINER, "/var/ossec/bin/wazuh-logtest", "-q",
        "-U", expected, "-l", case["location"],
        input=case["log"] + "\n",
    )
    return result.returncode == 0, (result.stdout + result.stderr).strip()


def run_fim_case(case):
    """Write the file into the monitored directory and return the top alert for it."""
    name = re.sub(r"[^a-z0-9]+", "-", case["name"].lower()).strip("-")
    path = f"{FIM_PATH}/{name}"
    docker("exec", "-i", CONTAINER, "sh", "-c", f"cat > {path}", input=case["content"])
    for _ in range(30):
        lines = docker("exec", CONTAINER, "grep", "-F", f'"path":"{path}"', ALERTS).stdout.splitlines()
        alerts = [json.loads(line) for line in lines if line.strip()]
        if alerts:
            time.sleep(2)  # let a child rule land after its parent
            lines = docker("exec", CONTAINER, "grep", "-F", f'"path":"{path}"', ALERTS).stdout.splitlines()
            top = max((json.loads(line) for line in lines if line.strip()), key=lambda a: a["rule"]["level"])
            rule = top["rule"]
            ok = rule["id"] == str(case["expect_rule"]) and rule["level"] == case["expect_level"]
            return ok, f"got rule {rule['id']} level {rule['level']}: {rule['description']}"
        time.sleep(2)
    return False, f"no alert for {path}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--keep", action="store_true", help="leave the manager container running")
    args = parser.parse_args()

    cases = []
    for path in sorted(TESTS_DIR.glob("*.yaml")):
        for case in yaml.safe_load(path.read_text()):
            cases.append((path.stem, case))

    fim_cases = []
    for path in sorted(FIM_DIR.glob("*.yaml")):
        for case in yaml.safe_load(path.read_text()):
            fim_cases.append((f"fim/{path.stem}", case))
    lists = sorted(p for p in LISTS_DIR.rglob("*") if p.is_file()) if LISTS_DIR.exists() else []

    start_manager(lists, fim_cases)
    failures = 0
    try:
        for suite, case in cases:
            ok, output = run_case(case)
            print(f"{'PASS' if ok else 'FAIL'}  {suite}: {case['name']} -> {case['expect_rule']}")
            if not ok:
                failures += 1
                print("      " + output.replace("\n", "\n      "))
        for suite, case in fim_cases:
            ok, output = run_fim_case(case)
            print(f"{'PASS' if ok else 'FAIL'}  {suite}: {case['name']} -> {case['expect_rule']}")
            if not ok:
                failures += 1
                print("      " + output)
    finally:
        if not args.keep:
            docker("rm", "-f", CONTAINER)

    total = len(cases) + len(fim_cases)
    print(f"\n{total - failures}/{total} detections passed")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
