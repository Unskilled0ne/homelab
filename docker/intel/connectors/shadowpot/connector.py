"""OpenCTI external-import connector: publish ShadowPot attacker IPs as STIX indicators.

It also imports the STIX bundles Specimen writes for each analysed honeypot payload
(malware, file hashes, C2 addresses, ATT&CK techniques) from SPECIMEN_OUTBOX.
"""

import datetime as dt
import ipaddress
import json
import os
import urllib.request

import stix2
from pycti import Identity, Indicator, OpenCTIConnectorHelper, StixCoreRelationship

AUTHOR_NAME = "ShadowPot Honeypot"
AUTHOR_ID = Identity.generate_id(AUTHOR_NAME, "organization")


def parse_events(lines):
    """Aggregate honeypot events per public source IP."""
    sources = {}
    for line in lines:
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        ip = ((event.get("source") or {}).get("ip") or "").strip()
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if not address.is_global:
            continue
        seen = dt.datetime.fromisoformat(event["timestamp"])
        entry = sources.setdefault(ip, {
            "version": address.version, "first_seen": seen, "last_seen": seen,
            "events": 0, "usernames": set(), "commands": set(), "techniques": set(),
            "country": (event.get("source") or {}).get("country_code"),
        })
        entry["events"] += 1
        entry["first_seen"] = min(entry["first_seen"], seen)
        entry["last_seen"] = max(entry["last_seen"], seen)
        if (event.get("auth") or {}).get("username"):
            entry["usernames"].add(event["auth"]["username"])
        if event.get("command"):
            entry["commands"].add(event["command"])
        if (event.get("mitre") or {}).get("id"):
            entry["techniques"].add(event["mitre"]["id"])
    return sources


def build_objects(sources, score):
    author = stix2.Identity(id=AUTHOR_ID, name=AUTHOR_NAME, identity_class="organization")
    objects = [author]
    for ip, entry in sorted(sources.items()):
        observable_type = "ipv4-addr" if entry["version"] == 4 else "ipv6-addr"
        observable_cls = stix2.IPv4Address if entry["version"] == 4 else stix2.IPv6Address
        pattern = f"[{observable_type}:value = '{ip}']"
        labels = ["honeypot", "shadowpot"] + sorted(t.lower() for t in entry["techniques"])
        description = (
            f"{entry['events']} ShadowPot events between {entry['first_seen'].isoformat()} and "
            f"{entry['last_seen'].isoformat()}. Usernames tried: {', '.join(sorted(entry['usernames'])) or 'none'}. "
            f"Commands: {len(entry['commands'])} unique."
        )
        observable = observable_cls(
            value=ip,
            custom_properties={"x_opencti_score": score, "x_opencti_created_by_ref": AUTHOR_ID},
        )
        indicator = stix2.Indicator(
            id=Indicator.generate_id(pattern),
            name=ip,
            description=description,
            pattern=pattern,
            pattern_type="stix",
            valid_from=entry["first_seen"],
            labels=labels,
            created_by_ref=AUTHOR_ID,
            custom_properties={"x_opencti_score": score, "x_opencti_main_observable_type": observable_type.title()},
        )
        relationship = stix2.Relationship(
            id=StixCoreRelationship.generate_id("based-on", indicator.id, observable.id),
            relationship_type="based-on",
            source_ref=indicator.id,
            target_ref=observable.id,
            created_by_ref=AUTHOR_ID,
        )
        objects += [observable, indicator, relationship]
    return objects


def soapstone_message(sources):
    """Summarise newly imported attackers for the #orange-soapstone channel."""
    ranked = sorted(sources.items(), key=lambda item: item[1]["events"], reverse=True)
    lines = [
        f"`{ip}` {entry['country'] or '??'}: {entry['events']} events"
        + (f", {', '.join(sorted(entry['techniques']))}" if entry["techniques"] else "")
        for ip, entry in ranked[:15]
    ]
    return {
        "channel": "orange-soapstone",
        "title": f"Be wary of {len(sources)} new attacker{'s' if len(sources) != 1 else ''}",
        "description": "\n".join(lines),
        "fields": {"Score": os.environ.get("SHADOWPOT_SCORE", "60"), "Source": "ShadowPot to OpenCTI"},
    }


class ShadowPotConnector:
    def __init__(self):
        self.helper = OpenCTIConnectorHelper({})
        self.log_path = os.environ.get("SHADOWPOT_LOG", "/var/log/shadowpot/shadowpot.json")
        self.interval = int(os.environ.get("SHADOWPOT_INTERVAL", "300"))
        self.score = int(os.environ.get("SHADOWPOT_SCORE", "60"))
        self.herald_url = os.environ.get("HERALD_URL", "")
        self.outbox = os.environ.get("SPECIMEN_OUTBOX", "")

    def read_new_lines(self, offset):
        with open(self.log_path, encoding="utf-8") as handle:
            handle.seek(0, os.SEEK_END)
            if handle.tell() < offset:
                offset = 0
            handle.seek(offset)
            lines = handle.readlines()
            return lines, handle.tell()

    def import_specimen(self, state):
        """Send every Specimen bundle newer than the last one imported."""
        if not self.outbox or not os.path.isdir(self.outbox):
            return
        last = state.get("specimen_mtime", 0.0)
        bundles = sorted(
            (entry.stat().st_mtime, entry.path)
            for entry in os.scandir(self.outbox)
            if entry.name.endswith(".json") and entry.is_file() and entry.stat().st_mtime > last
        )
        for mtime, path in bundles:
            with open(path, encoding="utf-8") as handle:
                bundle = handle.read()
            work_id = self.helper.api.work.initiate_work(
                self.helper.connect_id, f"Specimen {os.path.basename(path)[:16]}"
            )
            self.helper.send_stix2_bundle(bundle, work_id=work_id, cleanup_inconsistent_bundle=True)
            self.helper.api.work.to_processed(work_id, f"Specimen analysis {os.path.basename(path)}")
            state["specimen_mtime"] = mtime

    def process(self):
        state = self.helper.get_state() or {}
        self.import_specimen(state)
        try:
            lines, offset = self.read_new_lines(state.get("offset", 0))
        except FileNotFoundError:
            self.helper.connector_logger.warning(f"{self.log_path} not found")
            self.helper.set_state(state)
            return
        sources = parse_events(lines)
        if sources:
            work_id = self.helper.api.work.initiate_work(
                self.helper.connect_id, f"ShadowPot import {dt.datetime.now(dt.UTC).isoformat()}"
            )
            bundle = stix2.Bundle(objects=build_objects(sources, self.score), allow_custom=True)
            self.helper.send_stix2_bundle(bundle.serialize(), work_id=work_id, cleanup_inconsistent_bundle=True)
            self.helper.api.work.to_processed(work_id, f"{len(sources)} attacker IPs from {len(lines)} events")
            self.announce(sources)
        state["offset"] = offset
        self.helper.set_state(state)

    def announce(self, sources):
        if not self.herald_url:
            return
        request = urllib.request.Request(
            self.herald_url, data=json.dumps(soapstone_message(sources)).encode(),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        try:
            urllib.request.urlopen(request, timeout=10).close()
        except OSError as error:
            self.helper.connector_logger.warning(f"herald unreachable: {error}")

    def run(self):
        self.helper.schedule_process(message_callback=self.process, duration_period=self.interval)


if __name__ == "__main__":
    ShadowPotConnector().run()
