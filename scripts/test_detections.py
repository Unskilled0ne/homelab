#!/usr/bin/env python3
"""Replay sample events through a throwaway Wazuh manager and assert which rule fires."""

import argparse
import pathlib
import subprocess
import sys
import time

import yaml

REPO = pathlib.Path(__file__).resolve().parent.parent
RULES_DIR = REPO / "docker/security/wazuh-docker/single-node/config/wazuh_rules"
TESTS_DIR = REPO / "detections/tests"
IMAGE = "wazuh/wazuh-manager:4.14.11"
CONTAINER = "wazuh-detection-tests"
SOCKET = "/var/ossec/queue/sockets/logtest"


def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], check=False, text=True, capture_output=True, **kwargs)


def start_manager():
    docker("rm", "-f", CONTAINER)
    mounts = []
    for rule_file in sorted(RULES_DIR.glob("*.xml")):
        mounts += ["-v", f"{rule_file}:/wazuh-config-mount/etc/rules/{rule_file.name}:ro"]
    result = docker("run", "-d", "--name", CONTAINER, "--network", "none", *mounts, IMAGE)
    if result.returncode != 0:
        sys.exit(f"failed to start {IMAGE}: {result.stderr.strip()}")
    for _ in range(60):
        if docker("exec", CONTAINER, "test", "-S", SOCKET).returncode == 0:
            return
        time.sleep(2)
    print(docker("logs", "--tail", "40", CONTAINER).stdout)
    sys.exit("wazuh-logtest socket never came up")


def run_case(case):
    expected = f"{case['expect_rule']}:{case['expect_level']}:json"
    result = docker(
        "exec", "-i", CONTAINER, "/var/ossec/bin/wazuh-logtest", "-q",
        "-U", expected, "-l", case["location"],
        input=case["log"] + "\n",
    )
    return result.returncode == 0, (result.stdout + result.stderr).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--keep", action="store_true", help="leave the manager container running")
    args = parser.parse_args()

    cases = []
    for path in sorted(TESTS_DIR.glob("*.yaml")):
        for case in yaml.safe_load(path.read_text()):
            cases.append((path.stem, case))

    start_manager()
    failures = 0
    try:
        for suite, case in cases:
            ok, output = run_case(case)
            print(f"{'PASS' if ok else 'FAIL'}  {suite}: {case['name']} -> {case['expect_rule']}")
            if not ok:
                failures += 1
                print("      " + output.replace("\n", "\n      "))
    finally:
        if not args.keep:
            docker("rm", "-f", CONTAINER)

    print(f"\n{len(cases) - failures}/{len(cases)} detections passed")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
