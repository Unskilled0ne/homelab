#!/usr/bin/env python3
"""Run Atomic Red Team tests in the isolated range and measure what Falco and Wazuh detected."""

import argparse
import datetime as dt
import json
import os
import pathlib
import re
import subprocess
import sys
import time
import urllib.request

import yaml

REPO = pathlib.Path(__file__).resolve().parent.parent
SELECTION = REPO / "docker/range/atomics.yml"
REPORTS = REPO / "reports/coverage"
CACHE = pathlib.Path(os.environ.get("XDG_CACHE_HOME", pathlib.Path.home() / ".cache")) / "homelab-range"
TEXTFILE = pathlib.Path(os.environ.get("HOMELAB_STATE", pathlib.Path.home() / ".local/state/homelab")) / "textfile"
ART_RAW = "https://raw.githubusercontent.com/redcanaryco/atomic-red-team/{commit}/atomics/{t}/{t}.yaml"
WAZUH_MANAGER = "single-node-wazuh.manager-1"
SCORES = {"detected": 100, "alerted": 50, "missed": 0, "error": 0}
HERALD_URL = os.environ.get("HERALD_URL", "http://127.0.0.1:9095/event")


def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], check=False, text=True, capture_output=True, **kwargs)


def utcnow():
    return dt.datetime.now(dt.UTC)


def load_atomic(commit, technique):
    path = CACHE / commit / f"{technique}.yaml"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(ART_RAW.format(commit=commit, t=technique), timeout=30) as resp:
            path.write_bytes(resp.read())
    return yaml.safe_load(path.read_text())


def find_test(atomic, guid):
    for test in atomic["atomic_tests"]:
        if test["auto_generated_guid"] == guid:
            return test
    raise KeyError(f"{atomic['attack_technique']}: no test with guid {guid}")


def render(command, test):
    args = {k: str(v.get("default", "")) for k, v in (test.get("input_arguments") or {}).items()}
    return re.sub(r"#\{(\w+)\}", lambda m: args.get(m.group(1), m.group(0)), command or "")


def assert_isolated(container):
    result = docker("inspect", container, "--format", "{{json .NetworkSettings.Networks}}")
    if result.returncode != 0:
        sys.exit(f"{container} is not running; start it with: docker compose -f docker/range/docker-compose.yml up -d --build")
    for network in json.loads(result.stdout):
        internal = docker("network", "inspect", network, "--format", "{{.Internal}}").stdout.strip()
        if internal != "true":
            sys.exit(f"refusing to run: {container} is attached to non-internal network '{network}'")


def run_test(container, technique, test, timeout):
    executor = test["executor"]
    shell = "bash" if executor["name"] == "bash" else "sh"
    command = render(executor["command"], test)
    started = utcnow()
    try:
        result = docker("exec", container, shell, "-c", command, timeout=timeout)
        status = "ok" if result.returncode == 0 else f"exit {result.returncode}"
    except subprocess.TimeoutExpired:
        status = "timeout"
    finished = utcnow()
    if executor.get("cleanup_command"):
        try:
            docker("exec", container, shell, "-c", render(executor["cleanup_command"], test), timeout=timeout)
        except subprocess.TimeoutExpired:
            pass
    return {
        "technique": technique,
        "guid": test["auto_generated_guid"],
        "name": test["name"],
        "execution": status,
        "started": started.isoformat(),
        "finished": finished.isoformat(),
    }


def parse_ts(value):
    value = re.sub(r"(\.\d{6})\d+", r"\1", value.replace("Z", "+00:00"))
    return dt.datetime.fromisoformat(value)


def falco_events(since, container):
    result = docker("logs", "--since", since.isoformat(), "falco")
    events = []
    for line in (result.stdout + result.stderr).splitlines():
        if not line.startswith("{"):
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if (event.get("output_fields") or {}).get("container.name") != container:
            continue
        events.append({
            "source": "falco",
            "time": parse_ts(event["time"]),
            "rule": event.get("rule"),
            "techniques": [t for t in event.get("tags") or [] if re.fullmatch(r"T\d{4}(\.\d{3})?", t)],
        })
    return events


def wazuh_alerts(since):
    if docker("inspect", WAZUH_MANAGER).returncode != 0:
        return []
    result = docker("exec", WAZUH_MANAGER, "cat", "/var/ossec/logs/alerts/alerts.json")
    alerts = []
    for line in result.stdout.splitlines():
        try:
            alert = json.loads(line)
        except json.JSONDecodeError:
            continue
        when = parse_ts(alert["timestamp"].replace("+0000", "+00:00"))
        if when < since:
            continue
        mitre = (alert.get("rule") or {}).get("mitre") or {}
        alerts.append({
            "source": "wazuh",
            "time": when,
            "rule": f"{alert['rule']['id']}: {alert['rule'].get('description', '')}",
            "techniques": mitre.get("id") or [],
        })
    return alerts


def technique_matches(expected, observed):
    return observed == expected or expected.startswith(observed + ".") or observed.startswith(expected + ".")


def grade(result, detections, grace):
    start = parse_ts(result["started"])
    end = parse_ts(result["finished"]) + dt.timedelta(seconds=grace)
    hits = [d for d in detections if start <= d["time"] <= end]
    result["detections"] = sorted({f"{d['source']}: {d['rule']}" for d in hits})
    if result["execution"] not in ("ok",) and not hits:
        result["verdict"] = "error"
    elif any(technique_matches(result["technique"], t) for d in hits for t in d["techniques"]):
        result["verdict"] = "detected"
    elif hits:
        result["verdict"] = "alerted"
    else:
        result["verdict"] = "missed"
    return result


def navigator_layer(results, stamp):
    by_technique = {}
    for r in results:
        by_technique.setdefault(r["technique"], []).append(r)
    techniques = []
    for technique, runs in sorted(by_technique.items()):
        score = round(sum(SCORES[r["verdict"]] for r in runs) / len(runs))
        comment = "; ".join(f"{r['name']}: {r['verdict']}" for r in runs)
        techniques.append({"techniqueID": technique, "score": score, "comment": comment,
                           "enabled": True, "showSubtechniques": True})
    return {
        "name": f"Homelab detection coverage {stamp}",
        "versions": {"layer": "4.5", "navigator": "5.1.0"},
        "domain": "enterprise-attack",
        "description": "Atomic Red Team tests executed in the isolated range, scored by Falco and Wazuh detections",
        "techniques": techniques,
        "gradient": {"colors": ["#e5534b", "#e8b339", "#57ab5a"], "minValue": 0, "maxValue": 100},
        "legendItems": [
            {"label": "Detected with correct technique", "color": "#57ab5a"},
            {"label": "Alerted, technique not mapped", "color": "#e8b339"},
            {"label": "Missed", "color": "#e5534b"},
        ],
    }


def markdown_report(results, stamp, ratio):
    counts = {v: sum(r["verdict"] == v for r in results) for v in SCORES}
    lines = [
        f"# Detection coverage {stamp}", "",
        (f"Coverage score: **{ratio:.0%}** across {len(results)} Atomic Red Team tests "
         f"({counts['detected']} detected, {counts['alerted']} alerted, {counts['missed']} missed, {counts['error']} errors)."),
        "", "| Technique | Test | Execution | Verdict | Detections |", "| --- | --- | --- | --- | --- |",
    ]
    for r in results:
        lines.append(f"| {r['technique']} | {r['name']} | {r['execution']} | {r['verdict']} | "
                     f"{'<br>'.join(r['detections']) or '-'} |")
    return "\n".join(lines) + "\n"


def write_metrics(results, ratio):
    TEXTFILE.mkdir(parents=True, exist_ok=True)
    lines = [
        "# TYPE homelab_detection_coverage_ratio gauge",
        f"homelab_detection_coverage_ratio {ratio:.4f}",
        "# TYPE homelab_detection_last_run_timestamp_seconds gauge",
        f"homelab_detection_last_run_timestamp_seconds {int(time.time())}",
        "# TYPE homelab_detection_test_score gauge",
    ]
    for r in results:
        lines.append(f'homelab_detection_test_score{{technique="{r["technique"]}",guid="{r["guid"]}"}} '
                     f'{SCORES[r["verdict"]] / 100:.2f}')
    tmp = TEXTFILE / "detection.prom.tmp"
    tmp.write_text("\n".join(lines) + "\n")
    tmp.chmod(0o644)
    tmp.replace(TEXTFILE / "detection.prom")


def herald(results, ratio, stamp):
    counts = {v: sum(r["verdict"] == v for r in results) for v in SCORES}
    missed = [f"{r['technique']} {r['name']}" for r in results if r["verdict"] in ("missed", "error")]
    event = {
        "channel": "oolacile-arena",
        "title": f"Arena trial {stamp}: {ratio:.0%} coverage",
        "description": "\n".join(missed[:15]) or "Every technique was detected.",
        "fields": {verdict: count for verdict, count in counts.items()},
        "level": "failure" if missed else "success",
    }
    request = urllib.request.Request(HERALD_URL, data=json.dumps(event).encode(), method="POST",
                                     headers={"Content-Type": "application/json"})
    try:
        urllib.request.urlopen(request, timeout=10).close()
    except OSError as error:
        print(f"herald unreachable: {error}", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--only", nargs="*", help="limit to these technique IDs")
    parser.add_argument("--timeout", type=int, default=60)
    parser.add_argument("--grace", type=int, default=5, help="seconds after a test to attribute detections")
    parser.add_argument("--settle", type=int, default=20, help="seconds to wait for Wazuh before collecting")
    parser.add_argument("--list", action="store_true", help="show the selected tests and exit")
    args = parser.parse_args()

    selection = yaml.safe_load(SELECTION.read_text())
    container = selection["target"]
    plan = []
    for entry in selection["tests"]:
        if args.only and entry["technique"] not in args.only:
            continue
        atomic = load_atomic(selection["atomic_red_team_commit"], entry["technique"])
        plan.append((entry["technique"], find_test(atomic, entry["guid"])))

    if args.list:
        for technique, test in plan:
            print(f"{technique:10} {test['auto_generated_guid']}  {test['name']}")
        return

    assert_isolated(container)
    if docker("inspect", "falco").returncode != 0:
        sys.exit("falco is not running; deploy the security stack first")

    run_start = utcnow()
    results = []
    for technique, test in plan:
        result = run_test(container, technique, test, args.timeout)
        print(f"{technique:10} {result['execution']:8} {test['name']}")
        results.append(result)
        time.sleep(1)

    time.sleep(args.settle)
    detections = falco_events(run_start, container) + wazuh_alerts(run_start)
    results = [grade(r, detections, args.grace) for r in results]
    ratio = sum(SCORES[r["verdict"]] for r in results) / (100 * len(results)) if results else 0.0

    stamp = run_start.strftime("%Y-%m-%dT%H%MZ")
    out = REPORTS / stamp
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    (out / "navigator-layer.json").write_text(json.dumps(navigator_layer(results, stamp), indent=2) + "\n")
    (out / "report.md").write_text(markdown_report(results, stamp, ratio))
    write_metrics(results, ratio)
    herald(results, ratio, stamp)

    print(f"\ncoverage {ratio:.0%} -> {out.relative_to(REPO)}")


if __name__ == "__main__":
    main()
