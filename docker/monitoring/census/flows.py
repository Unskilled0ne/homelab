#!/usr/bin/env python3
"""Summarise the Pi sensor's Zeek logs for the Census page.

Reads Zeek conn.log and dns.log JSON lines on stdin and keeps flows.json up to
date: who talked to whom, how many packets, and whether it worked.

    ssh scaleless tail -q -n 30000 -F /var/log/zeek/conn.log /var/log/zeek/dns.log | flows.py OUT
"""

import ipaddress
import json
import os
import sys
import threading
import time
from collections import deque

WINDOWS = {"1h": 3600, "24h": 86400}
MAX_CONNECTIONS = 60000
MAX_NAMES = 5000
RECENT = 300
SCAN_PORTS = 20
WRITE_EVERY = 30
CONNECTED = {"SF", "S1", "S2", "S3", "RSTO", "RSTR"}


def is_group(ip):
    """Multicast or broadcast: nobody is expected to answer."""
    addr = ipaddress.ip_address(ip)
    return addr.is_multicast or (addr.version == 4 and ip.endswith(".255"))


def result(state, dst):
    if is_group(dst):
        return "announcement"
    if state in CONNECTED:
        return "ok"
    return {"REJ": "refused", "S0": "no answer"}.get(state, "partial")


def parse_conn(rec):
    return {
        "ts": float(rec["ts"]),
        "src": rec["id.orig_h"],
        "dst": rec["id.resp_h"],
        "port": int(rec["id.resp_p"]),
        "proto": rec["proto"],
        "service": rec.get("service", ""),
        "result": result(rec.get("conn_state", ""), rec["id.resp_h"]),
        "pkts_out": int(rec.get("orig_pkts", 0)),
        "pkts_in": int(rec.get("resp_pkts", 0)),
        "bytes_out": int(rec.get("orig_ip_bytes", 0)),
        "bytes_in": int(rec.get("resp_ip_bytes", 0)),
    }


class Flows:
    def __init__(self):
        self.connections = deque(maxlen=MAX_CONNECTIONS)
        self.names = {}
        self.lock = threading.Lock()

    def feed(self, line):
        """Take one log line; False if it is not a usable record."""
        try:
            rec = json.loads(line)
            if "query" in rec:
                self.learn_names(rec)
            else:
                conn = parse_conn(rec)
                with self.lock:
                    self.connections.append(conn)
        except (ValueError, KeyError, TypeError, AttributeError):
            return False
        return True

    def learn_names(self, rec):
        for answer in rec.get("answers") or []:
            try:
                ip = str(ipaddress.ip_address(answer))
            except ValueError:
                continue
            with self.lock:
                self.names.pop(ip, None)
                self.names[ip] = rec["query"]
                if len(self.names) > MAX_NAMES:
                    del self.names[next(iter(self.names))]

    def summary(self, now):
        with self.lock:
            conns = sorted((c for c in self.connections if now - c["ts"] <= max(WINDOWS.values())),
                           key=lambda c: c["ts"])
            names = dict(self.names)
        shown = {ip for c in conns for ip in (c["src"], c["dst"])}
        return {
            "updated": now,
            "names": {ip: name for ip, name in names.items() if ip in shown},
            "windows": {key: conversations([c for c in conns if now - c["ts"] <= secs])
                        for key, secs in WINDOWS.items()},
            "recent": conns[-RECENT:][::-1],
        }


def conversations(conns):
    """One row per source, destination and port, busiest first."""
    rows = {}
    for c in conns:
        key = (c["src"], c["dst"], c["port"], c["proto"])
        row = rows.setdefault(key, {"src": c["src"], "dst": c["dst"], "port": c["port"], "proto": c["proto"],
                                    "service": "", "connections": 0, "results": {}, "last": 0,
                                    "pkts_out": 0, "pkts_in": 0, "bytes_out": 0, "bytes_in": 0})
        row["connections"] += 1
        row["results"][c["result"]] = row["results"].get(c["result"], 0) + 1
        row["service"] = c["service"] or row["service"]
        row["last"] = max(row["last"], c["ts"])
        for field in ("pkts_out", "pkts_in", "bytes_out", "bytes_in"):
            row[field] += c[field]
    return sorted(fold_scans(rows.values()), key=lambda r: r["pkts_out"] + r["pkts_in"], reverse=True)


def fold_scans(rows):
    """Turn a source trying many ports of one device in vain into a single row."""
    tried, kept = {}, []
    for row in rows:
        if row["results"].keys() <= {"refused", "no answer"} and row["connections"] <= 3:
            tried.setdefault((row["src"], row["dst"], row["proto"]), []).append(row)
        else:
            kept.append(row)
    for group in tried.values():
        if len(group) < SCAN_PORTS:
            kept += group
            continue
        scan = dict(group[0], port=0, service="", results={}, ports=len(group), last=max(r["last"] for r in group))
        for field in ("connections", "pkts_out", "pkts_in", "bytes_out", "bytes_in"):
            scan[field] = sum(r[field] for r in group)
        for row in group:
            for name, count in row["results"].items():
                scan["results"][name] = scan["results"].get(name, 0) + count
        kept.append(scan)
    return kept


def write(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f)
    os.replace(tmp, path)


def main():
    path = sys.argv[1]
    flows = Flows()

    def writer():
        time.sleep(3)
        while True:
            try:
                write(path, flows.summary(time.time()))
            except OSError as exc:
                print(f"cannot write {path}: {exc}", file=sys.stderr)
            time.sleep(WRITE_EVERY)

    threading.Thread(target=writer, daemon=True).start()
    for line in sys.stdin:
        flows.feed(line)
    sys.exit("the sensor log stream ended")


if __name__ == "__main__":
    main()
