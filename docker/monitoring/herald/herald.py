#!/usr/bin/env python3
"""Herald: relays homelab events to the Dark Souls themed Discord channels.

Each channel's webhook URL is read from $HERALD_WEBHOOK_DIR/<channel>.
"""

import json
import logging
import os
import queue
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

WEBHOOK_DIR = os.environ.get("HERALD_WEBHOOK_DIR", "/run/herald")
LISTEN = int(os.environ.get("HERALD_PORT", "8080"))
WAZUH_MIN_LEVEL = int(os.environ.get("HERALD_WAZUH_MIN_LEVEL", "10"))
SENSOR_MIN_LEVEL = int(os.environ.get("HERALD_SENSOR_MIN_LEVEL", "7"))
SENSOR_AGENTS = set(filter(None, os.environ.get("HERALD_SENSOR_AGENTS", "scaleless").split(",")))
DEDUP_SECONDS = int(os.environ.get("HERALD_DEDUP_SECONDS", "300"))

CHANNELS = {
    "firelink-shrine": (0xE8B04B, "Firelink Shrine"),
    "you-died": (0x8B0000, "YOU DIED"),
    "hollowing": (0xB8860B, "Don't you dare go Hollow"),
    "bonfire-lit": (0xFF7A00, "BONFIRE LIT"),
    "dark-spirit-invaded": (0xA01020, "Invaded by Dark Spirit"),
    "mimic-chests": (0x7A5230, "The chest bares its teeth"),
    "forest-hunters": (0x2E6B3A, "Trespassers of Darkroot"),
    "sentinels-of-anor-londo": (0xC0C8D8, "The Sentinels stand watch"),
    "orange-soapstone": (0xF08030, "Try reading the message"),
    "andre-of-astora": (0x8A8A8A, "The forge of Andre"),
    "estus-flask": (0xE0A030, "Estus restored"),
    "oolacile-arena": (0x5A3A8A, "Oolacile Arena"),
    "bell-of-awakening": (0xC9A227, "A bell tolls in the distance"),
    "boss-soul": (0x9B59B6, "Great Soul claimed"),
    "undead-burg": (0x6B7280, "The Undead Burg stirs"),
    "the-abyss": (0x1B1B2A, "The Abyss stirs"),
}
FAILURE_COLOUR = 0x8B0000

log = logging.getLogger("herald")
outbox = queue.Queue(maxsize=1000)
recent = {}
recent_lock = threading.Lock()


def clip(text, limit):
    text = str(text or "")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def embed(channel, title, description="", fields=(), colour=None, footer=None):
    default_colour, default_footer = CHANNELS[channel]
    body = {
        "title": clip(title, 256),
        "description": clip(description, 4000),
        "color": default_colour if colour is None else colour,
        "footer": {"text": clip(footer or default_footer, 2048)},
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "fields": [
            {"name": clip(name, 256), "value": clip(value, 1024), "inline": True}
            for name, value in fields
            if value not in (None, "", [])
        ][:25],
    }
    return channel, body


def duplicate(key):
    now = time.monotonic()
    with recent_lock:
        for stale in [k for k, seen in recent.items() if now - seen > DEDUP_SECONDS]:
            del recent[stale]
        if key in recent:
            return True
        recent[key] = now
        return False


def from_alertmanager(payload):
    messages = []
    for alert in payload.get("alerts", []):
        labels, notes = alert.get("labels", {}), alert.get("annotations", {})
        name = labels.get("alertname", "unknown")
        fields = [
            ("Instance", labels.get("instance")),
            ("Job", labels.get("job")),
            ("Severity", labels.get("severity")),
        ]
        description = notes.get("description") or notes.get("summary", "")
        if alert.get("status") == "resolved":
            messages.append(embed("bonfire-lit", f"Bonfire lit: {name}", description, fields))
            continue
        severity = labels.get("severity", "warning")
        targets = []
        if labels.get("channel") in CHANNELS:
            targets.append(labels["channel"])
        if severity == "critical":
            targets.append("you-died")
        if not targets:
            targets.append("hollowing")
        prefix = "YOU DIED" if severity == "critical" else "Hollowing"
        colour = FAILURE_COLOUR if severity == "critical" else None
        for channel in dict.fromkeys(targets):
            messages.append(embed(channel, f"{prefix}: {name}", description, fields, colour))
    return messages


def from_wazuh(alert):
    rule, agent, data = alert.get("rule", {}), alert.get("agent", {}), alert.get("data", {})
    level = int(rule.get("level", 0))
    groups = set(rule.get("groups", []))
    from_sensor = agent.get("name") in SENSOR_AGENTS or groups & {"suricata", "zeek", "ids"}
    channel = "sentinels-of-anor-londo" if from_sensor else "dark-spirit-invaded"
    if level < (SENSOR_MIN_LEVEL if from_sensor else WAZUH_MIN_LEVEL):
        return []
    if duplicate(("wazuh", rule.get("id"), agent.get("name"), data.get("src_ip") or data.get("srcip"))):
        return []
    mitre = rule.get("mitre", {})
    fields = [
        ("Rule", f"{rule.get('id')} (level {level})"),
        ("Agent", agent.get("name")),
        ("ATT&CK", ", ".join(mitre.get("id", []))),
        ("Tactic", ", ".join(mitre.get("tactic", []))),
        ("Source", data.get("src_ip") or data.get("srcip") or data.get("src")),
        ("Destination", data.get("dest_ip") or data.get("dstip") or data.get("dst")),
    ]
    if data.get("rule") and data.get("output"):
        title, description = f"Falco: {data['rule']}", data["output"]
    else:
        title, description = rule.get("description", "Unknown detection"), alert.get("full_log", "")
    colour = FAILURE_COLOUR if level >= 12 else None
    return [embed(channel, title, clip(description, 1000), fields, colour)]


def from_crowdsec(alerts):
    messages = []
    for alert in alerts if isinstance(alerts, list) else [alerts]:
        scenario = alert.get("scenario", "")
        source = alert.get("source", {})
        ip = source.get("ip") or source.get("value", "")
        decisions = alert.get("decisions") or []
        duration = decisions[0].get("duration") if decisions else None
        if duplicate(("crowdsec", scenario, ip)):
            continue
        fields = [
            ("IP", ip),
            ("Country", source.get("cn")),
            ("AS", source.get("as_name")),
            ("Ban", duration),
            ("Events", alert.get("events_count")),
        ]
        if "shadowpot" in scenario:
            messages.append(embed("mimic-chests", f"A Mimic caught {ip}", scenario, fields))
        else:
            messages.append(embed("forest-hunters", f"Trespasser {ip} cut down", scenario, fields))
    return messages


def from_apprise(payload):
    kind = payload.get("type", "info")
    colour = FAILURE_COLOUR if kind == "failure" else None
    return [embed("andre-of-astora", payload.get("title") or "Doco-CD", payload.get("body", ""), (), colour)]


def from_event(payload):
    channel = payload.get("channel")
    if channel not in CHANNELS:
        raise ValueError(f"unknown channel {channel!r}")
    fields = [(str(k), str(v)) for k, v in (payload.get("fields") or {}).items()]
    colour = FAILURE_COLOUR if payload.get("level") == "failure" else None
    return [embed(channel, payload.get("title", ""), payload.get("description", ""), fields, colour,
                  payload.get("footer"))]


ROUTES = {
    "/alertmanager": from_alertmanager,
    "/wazuh": from_wazuh,
    "/crowdsec": from_crowdsec,
    "/notify": from_apprise,
    "/event": from_event,
}


def webhook_url(channel):
    with open(os.path.join(WEBHOOK_DIR, channel), encoding="utf-8") as handle:
        return handle.read().strip()


def deliver(channel, body):
    data = json.dumps({"embeds": [body], "allowed_mentions": {"parse": []}}).encode()
    for attempt in range(1, 6):
        request = urllib.request.Request(
            webhook_url(channel), data=data, method="POST",
            headers={"Content-Type": "application/json", "User-Agent": "herald/1.0"},
        )
        try:
            with urllib.request.urlopen(request, timeout=15):
                log.info("%s: %s", channel, body["title"])
                return
        except urllib.error.HTTPError as error:
            if error.code == 429:
                retry = json.loads(error.read() or b"{}").get("retry_after", 2)
                time.sleep(float(retry) + 0.5)
                continue
            if error.code < 500:
                log.error("%s rejected message: HTTP %s", channel, error.code)
                return
        except (urllib.error.URLError, TimeoutError) as error:
            log.warning("%s attempt %d failed: %s", channel, attempt, error)
        time.sleep(2 * attempt)
    log.error("%s: giving up after retries", channel)


def sender():
    while True:
        channel, body = outbox.get()
        try:
            deliver(channel, body)
        except OSError as error:
            log.error("%s: %s", channel, error)
        time.sleep(0.5)


class Handler(BaseHTTPRequestHandler):
    def reply(self, code, message=""):
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(message.encode())

    def do_GET(self):
        if self.path == "/healthz":
            self.reply(200, "ok\n")
        else:
            self.reply(404)

    def do_POST(self):
        route = ROUTES.get(self.path.split("?")[0])
        if route is None:
            return self.reply(404)
        try:
            length = int(self.headers.get("Content-Length", 0))
            payload = json.loads(self.rfile.read(min(length, 1 << 20)) or b"{}")
            messages = route(payload)
        except (ValueError, TypeError, AttributeError) as error:
            return self.reply(400, f"{error}\n")
        for message in messages:
            try:
                outbox.put_nowait(message)
            except queue.Full:
                log.error("outbox full, dropping %s message", message[0])
        self.reply(200, f"{len(messages)} queued\n")

    def log_message(self, fmt, *args):
        log.debug(fmt, *args)


def main():
    logging.basicConfig(level=os.environ.get("HERALD_LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(message)s")
    missing = [c for c in CHANNELS if not os.path.exists(os.path.join(WEBHOOK_DIR, c))]
    if missing:
        log.warning("no webhook for: %s", ", ".join(missing))
    threading.Thread(target=sender, daemon=True).start()
    log.info("listening on :%d", LISTEN)
    ThreadingHTTPServer(("", LISTEN), Handler).serve_forever()


if __name__ == "__main__":
    main()
