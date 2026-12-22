#!/usr/bin/env python3
"""Census: an inventory of every device on the homelab's networks.

Sources, all unprivileged:
  - the host's neighbour (ARP) table, for every device the workstation can see;
  - an active sweep of CENSUS_SWEEP_CIDRS only: one empty UDP datagram per
    address makes the kernel resolve it, so live hosts land in the ARP table;
  - passive mDNS, for the names and services devices announce about themselves;
  - the Tailscale local API, for tailnet devices wherever they are.

Serves Prometheus metrics on /metrics, the inventory as JSON on /devices and
a plain table on /.
"""

import fcntl
import fnmatch
import html
import ipaddress
import json
import logging
import os
import socket
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LISTEN = os.environ.get("CENSUS_LISTEN", "172.17.0.1:9330")
INTERVAL = int(os.environ.get("CENSUS_INTERVAL", "60"))
OFFLINE_AFTER = int(os.environ.get("CENSUS_OFFLINE_AFTER", "300"))
SERVICES_FOR = 3600
FORGET_AFTER = int(os.environ.get("CENSUS_FORGET_DAYS", "30")) * 86400
SWEEP_CIDRS = [c for c in os.environ.get("CENSUS_SWEEP_CIDRS", "10.42.0.0/24").split(",") if c.strip()]
SWEEP_MAX_HOSTS = 1024
IGNORE_IFACES = [i for i in os.environ.get("CENSUS_IGNORE_IFACES", "lo,docker0,br-*,veth*,tailscale*,CloudflareWARP,tun*,wg*").split(",") if i]
NETWORK_NAMES = dict(
    pair.split("=", 1)[::-1]
    for pair in os.environ.get("CENSUS_NETWORKS", "sensor-lan=enp4s0,wifi=wlan0").split(",")
    if "=" in pair
)
MDNS = os.environ.get("CENSUS_MDNS", "1") == "1"
ARP_FILE = os.environ.get("CENSUS_ARP_FILE", "/proc/net/arp")
OUI_FILE = os.environ.get("CENSUS_OUI_FILE", "/usr/share/hwdata/oui.txt")
NAMES_FILE = os.environ.get("CENSUS_NAMES_FILE", "/etc/census/names.json")
STATE_FILE = os.environ.get("CENSUS_STATE_FILE", "/var/lib/census/state.json")
TAILSCALE_SOCKET = os.environ.get("CENSUS_TAILSCALE_SOCKET", "/var/run/tailscale/tailscaled.sock")

log = logging.getLogger("census")
lock = threading.Lock()
devices = {}
mdns_names = {}
mdns_services = {}
stats = {"scan_duration": 0.0, "last_scan": 0.0, "errors": {}, "started": time.time()}


# --- sources ---------------------------------------------------------------

def ignored(iface):
    return any(fnmatch.fnmatch(iface, pattern) for pattern in IGNORE_IFACES)


def parse_arp(text):
    """Complete entries from /proc/net/arp as (ip, mac, iface)."""
    entries = []
    for line in text.splitlines()[1:]:
        cols = line.split()
        if len(cols) < 6 or not int(cols[2], 16) & 0x2 or cols[3] == "00:00:00:00:00:00":
            continue
        if not ignored(cols[5]):
            entries.append((cols[0], cols[3].lower(), cols[5]))
    return entries


def interfaces():
    """IPv4 address and network of each interface that is not ignored."""
    found = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for _, name in socket.if_nameindex():
            if ignored(name):
                continue
            req = struct.pack("256s", name[:15].encode())
            try:
                addr = socket.inet_ntoa(fcntl.ioctl(s.fileno(), 0x8915, req)[20:24])
                mask = socket.inet_ntoa(fcntl.ioctl(s.fileno(), 0x891B, req)[20:24])
            except OSError:
                continue
            try:
                with open(f"/sys/class/net/{name}/address") as f:
                    mac = f.read().strip().lower()
            except OSError:
                mac = ""
            found[name] = (addr, ipaddress.ip_network(f"{addr}/{mask}", strict=False), mac)
    return found


def sweep_targets(cidr, own=()):
    net = ipaddress.ip_network(cidr.strip(), strict=False)
    if net.version != 4 or net.num_addresses > SWEEP_MAX_HOSTS + 2:
        log.warning("not sweeping %s: only IPv4 networks of /22 or smaller", cidr)
        return []
    return [str(ip) for ip in net.hosts() if str(ip) not in own]


def sweep(targets):
    """Nudge the kernel into ARP-resolving each target; replies are not needed."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setblocking(False)
        for i, ip in enumerate(targets):
            try:
                s.sendto(b"", (ip, 9))
            except OSError:
                pass
            if i % 64 == 63:
                time.sleep(0.05)


def tailscale_status():
    conn = HTTPConnection("local-tailscaled.sock", timeout=5)
    conn.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    conn.sock.settimeout(5)
    conn.sock.connect(TAILSCALE_SOCKET)
    try:
        conn.request("GET", "/localapi/v0/status")
        resp = conn.getresponse()
        if resp.status != 200:
            raise OSError(f"tailscale local API returned {resp.status}")
        return json.load(resp)
    finally:
        conn.close()


def parse_rfc3339(value):
    try:
        ts = datetime.fromisoformat(value).timestamp()
    except (AttributeError, ValueError):
        return None
    return ts if ts > 0 else None


def tailscale_devices(status, now):
    found = []
    nodes = [(status.get("Self") or {}, True)] + [(p, False) for p in (status.get("Peer") or {}).values()]
    for node, is_self in nodes:
        ips = [ip for ip in node.get("TailscaleIPs") or [] if ":" not in ip]
        if not ips:
            continue
        online = is_self or bool(node.get("Online"))
        found.append({
            "id": "ts:" + (node.get("ID") or ips[0]),
            "ip": ips[0],
            "mac": "",
            "hostname": node.get("HostName") or (node.get("DNSName") or "").split(".")[0],
            "vendor": node.get("OS") or "",
            "network": "tailscale",
            "interface": "tailscale0",
            "source": "tailscale",
            "seen": now if online else parse_rfc3339(node.get("LastSeen")),
        })
    return found


# --- mDNS ------------------------------------------------------------------

def read_name(data, pos, depth=0):
    labels = []
    while depth < 20:
        length = data[pos]
        if length == 0:
            return ".".join(labels), pos + 1
        if length & 0xC0 == 0xC0:
            pointer = struct.unpack("!H", data[pos:pos + 2])[0] & 0x3FFF
            name, _ = read_name(data, pointer, depth + 1)
            labels.append(name)
            return ".".join(labels), pos + 2
        labels.append(data[pos + 1:pos + 1 + length].decode("utf-8", "replace"))
        pos += 1 + length
    raise ValueError("mDNS name compression loop")


def mdns_records(data):
    """(name, type, ttl, rdata offset, rdata length) for each record in an mDNS response."""
    qd, an, ns, ar = struct.unpack("!4H", data[4:12])
    if not struct.unpack("!H", data[2:4])[0] & 0x8000:
        return
    pos = 12
    for _ in range(qd):
        _, pos = read_name(data, pos)
        pos += 4
    for _ in range(an + ns + ar):
        name, pos = read_name(data, pos)
        rtype, _, ttl, rdlength = struct.unpack("!HHIH", data[pos:pos + 10])
        pos += 10
        yield name, rtype, ttl, pos, rdlength
        pos += rdlength


def parse_mdns(data):
    """IPv4 address -> name for every A record in an mDNS response."""
    found = {}
    for name, rtype, _, pos, rdlength in mdns_records(data):
        if rtype == 1 and rdlength == 4:
            short = name[:-6] if name.lower().endswith(".local") else name
            found[socket.inet_ntoa(data[pos:pos + 4])] = short
    return found


def parse_mdns_services(data):
    """Service types the sender offers, e.g. {"airplay", "ipp"}."""
    found = set()
    for name, rtype, ttl, pos, _ in mdns_records(data):
        if rtype != 12 or ttl == 0:
            continue
        if name.lower() == "_services._dns-sd._udp.local":
            name, _ = read_name(data, pos)
        labels = name.lower().split(".")
        if len(labels) == 3 and labels[0].startswith("_") and labels[1] in ("_tcp", "_udp") and labels[2] == "local":
            found.add(labels[0][1:])
    return found


def mdns_listener(addresses):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    s.bind(("", 5353))
    for addr in addresses:
        try:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                         socket.inet_aton("224.0.0.251") + socket.inet_aton(addr))
        except OSError as exc:
            log.warning("mDNS: cannot join on %s: %s", addr, exc)
    log.info("mDNS: listening passively on %s", ", ".join(addresses) or "nothing")
    while True:
        data, (sender, _) = s.recvfrom(9000)
        try:
            names = parse_mdns(data)
            services = parse_mdns_services(data)
        except (ValueError, IndexError, struct.error, UnicodeError):
            continue
        with lock:
            for ip, name in names.items():
                mdns_names[ip] = (name, time.time())
            for service in services:
                mdns_services.setdefault(sender, {})[service] = time.time()


# --- enrichment ------------------------------------------------------------

def load_oui(path=OUI_FILE):
    table = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                if "(hex)" in line:
                    prefix, _, vendor = line.partition("(hex)")
                    table[prefix.strip().replace("-", ":").lower()] = vendor.strip()
    except OSError as exc:
        log.warning("no OUI table (%s): vendors will be blank", exc)
    return table


def vendor_for(mac, oui):
    if not mac:
        return ""
    if int(mac[:2], 16) & 0x02:
        return "Private (randomised MAC)"
    return oui.get(mac[:8], "")


def load_names(path=NAMES_FILE):
    """Optional {"aa:bb:..": "name", "10.0.0.5": "name"} overrides."""
    try:
        with open(path) as f:
            return {k.lower(): v for k, v in json.load(f).items()}
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        log.warning("ignoring %s: %s", path, exc)
        return {}


rdns_cache = {}


def reverse_dns(ips, now):
    todo = [ip for ip in ips if now - rdns_cache.get(ip, ("", 0))[1] > 3600]

    def lookup(ip):
        try:
            return ip, socket.gethostbyaddr(ip)[0]
        except (OSError, UnicodeError):
            return ip, ""

    if todo:
        pool = ThreadPoolExecutor(max_workers=16)
        done, _ = wait([pool.submit(lookup, ip) for ip in todo], timeout=5)
        pool.shutdown(wait=False, cancel_futures=True)
        for future in done:
            ip, name = future.result()
            rdns_cache[ip] = (name, now)
    return {ip: rdns_cache.get(ip, ("", 0))[0] for ip in ips}


# --- inventory -------------------------------------------------------------

def merge(observed, now):
    """Fold one scan's observations into the inventory."""
    with lock:
        claimed = {o["ip"] for o in observed if o["id"].startswith("mac:")}
        for stale in [k for k, d in devices.items() if k.startswith("ip:") and d["ip"] in claimed]:
            del devices[stale]
        by_ip = {d["ip"]: k for k, d in devices.items()
                 if k.startswith("mac:") and now - d["last_seen"] <= OFFLINE_AFTER}
        for obs in observed:
            # An mDNS-only sighting of a device whose ARP entry has just expired.
            if obs["id"].startswith("ip:") and obs["ip"] in by_ip:
                devices.pop(obs["id"], None)
                obs["id"] = by_ip[obs["ip"]]
            seen = obs.pop("seen", None)
            dev = devices.setdefault(obs["id"], {"first_seen": seen or now, "last_seen": 0})
            dev.update({k: v for k, v in obs.items() if v or k not in dev})
            if seen:
                dev["last_seen"] = max(dev["last_seen"], seen)
                dev["first_seen"] = min(dev["first_seen"], seen)
        for gone in [k for k, d in devices.items() if now - d["last_seen"] > FORGET_AFTER]:
            del devices[gone]


def snapshot(now):
    with lock:
        rows = [dict(d, online=now - d["last_seen"] <= OFFLINE_AFTER) for d in devices.values()]
    return sorted(rows, key=lambda d: (d["network"], ipaddress.ip_address(d["ip"])))


def network_name(iface):
    return NETWORK_NAMES.get(iface, iface)


def scan(oui, ifaces=None, now=None):
    now = now or time.time()
    ifaces = interfaces() if ifaces is None else ifaces
    own = {addr for addr, _, _ in ifaces.values()}
    errors = {}

    targets = [ip for cidr in SWEEP_CIDRS for ip in sweep_targets(cidr, own)]
    if targets:
        sweep(targets)
        time.sleep(3)

    observed = []
    for name, (addr, _, mac) in ifaces.items():
        observed.append({"id": f"mac:{mac}" if mac else f"ip:{addr}", "ip": addr, "mac": mac,
                         "network": network_name(name), "interface": name, "source": "self", "seen": now})
    try:
        with open(ARP_FILE) as f:
            for ip, mac, iface in parse_arp(f.read()):
                observed.append({"id": f"mac:{mac}", "ip": ip, "mac": mac, "network": network_name(iface),
                                 "interface": iface, "source": "arp", "seen": now})
    except OSError as exc:
        errors["arp"] = str(exc)

    with lock:
        recent_mdns = {ip: n for ip, (n, t) in mdns_names.items() if now - t <= OFFLINE_AFTER}
        for ip in list(mdns_services):
            mdns_services[ip] = {s: t for s, t in mdns_services[ip].items() if now - t <= SERVICES_FOR}
            if not mdns_services[ip]:
                del mdns_services[ip]
        services = {ip: sorted(found) for ip, found in mdns_services.items()}
    for ip in recent_mdns:
        iface = next((n for n, (_, net, _) in ifaces.items() if ipaddress.ip_address(ip) in net), "")
        # Only addresses on a watched network: mDNS also advertises the host's
        # own Docker and VPN addresses.
        if not iface or ip in own or any(o["ip"] == ip for o in observed):
            continue
        observed.append({"id": f"ip:{ip}", "ip": ip, "mac": "", "network": network_name(iface),
                         "interface": iface, "source": "mdns", "seen": now})

    if os.path.exists(TAILSCALE_SOCKET):
        try:
            observed.extend(tailscale_devices(tailscale_status(), now))
        except (OSError, ValueError) as exc:
            errors["tailscale"] = str(exc)

    names = load_names()
    rdns = reverse_dns({o["ip"] for o in observed if not o.get("hostname")}, now)
    hostname = socket.gethostname()
    for o in observed:
        o["services"] = services.get(o["ip"], [])
        o["vendor"] = o.get("vendor") or vendor_for(o["mac"], oui)
        o["hostname"] = (names.get(o["mac"]) or names.get(o["ip"]) or o.get("hostname")
                         or recent_mdns.get(o["ip"]) or rdns.get(o["ip"])
                         or (hostname if o["source"] == "self" else ""))

    merge(observed, now)
    return errors


# --- state -----------------------------------------------------------------

def load_state(path=STATE_FILE):
    try:
        with open(path) as f:
            devices.update(json.load(f))
        log.info("loaded %d devices from %s", len(devices), path)
    except FileNotFoundError:
        pass
    except (OSError, ValueError) as exc:
        log.warning("starting with an empty inventory: %s", exc)


def save_state(path=STATE_FILE):
    with lock:
        data = json.dumps(devices)
    try:
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            f.write(data)
        os.replace(tmp, path)
    except OSError as exc:
        log.warning("cannot save state to %s: %s", path, exc)


# --- output ----------------------------------------------------------------

def label(value):
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def render_metrics(rows, now):
    out = [
        "# HELP census_device_info A device on a homelab network; the value is always 1.",
        "# TYPE census_device_info gauge",
    ]
    for d in rows:
        labels = ",".join(f'{k}="{label(d.get(k, ""))}"'
                          for k in ("id", "ip", "mac", "hostname", "vendor", "network", "interface", "source"))
        out.append(f"census_device_info{{{labels}}} 1")
    for metric, kind, help_text, field in (
        ("census_device_up", "gauge", "1 if the device was seen within CENSUS_OFFLINE_AFTER.", "online"),
        ("census_device_first_seen_timestamp_seconds", "gauge", "When the device was first seen.", "first_seen"),
        ("census_device_last_seen_timestamp_seconds", "gauge", "When the device was last seen.", "last_seen"),
    ):
        out += [f"# HELP {metric} {help_text}", f"# TYPE {metric} {kind}"]
        out += [f'{metric}{{id="{label(d["id"])}",network="{label(d["network"])}"}} {float(d[field]):.0f}'
                for d in rows]
    counts = {}
    for d in rows:
        key = (d["network"], "online" if d["online"] else "offline")
        counts[key] = counts.get(key, 0) + 1
    out += ["# HELP census_devices Devices per network and state.", "# TYPE census_devices gauge"]
    out += [f'census_devices{{network="{label(n)}",state="{s}"}} {c}' for (n, s), c in sorted(counts.items())]
    out += [
        "# HELP census_scan_duration_seconds How long the last scan took.",
        "# TYPE census_scan_duration_seconds gauge",
        f"census_scan_duration_seconds {stats['scan_duration']:.3f}",
        "# HELP census_last_scan_timestamp_seconds When the last scan finished.",
        "# TYPE census_last_scan_timestamp_seconds gauge",
        f"census_last_scan_timestamp_seconds {stats['last_scan']:.0f}",
        "# HELP census_started_timestamp_seconds When this census process started.",
        "# TYPE census_started_timestamp_seconds gauge",
        f"census_started_timestamp_seconds {stats['started']:.0f}",
        "# HELP census_source_up 0 if a discovery source failed on the last scan.",
        "# TYPE census_source_up gauge",
    ]
    for source in ("arp", "tailscale"):
        out.append(f'census_source_up{{source="{source}"}} {0 if source in stats["errors"] else 1}')
    return "\n".join(out) + "\n"


def render_html(rows, now):
    def ago(ts):
        secs = int(now - ts)
        for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
            if secs >= size:
                return f"{secs // size}{unit} ago"
        return "now"

    body = "".join(
        "<tr class='{}'><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
            "on" if d["online"] else "off", "●" if d["online"] else "○",
            *(html.escape(str(d.get(k, ""))) for k in ("hostname", "ip", "mac", "vendor", "network", "source")),
            html.escape(", ".join(d.get("services") or [])),
            ago(d["last_seen"]),
        ) for d in rows
    )
    online = sum(d["online"] for d in rows)
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>Census</title>
<meta http-equiv="refresh" content="30"><style>
body{{font:14px system-ui,sans-serif;margin:2rem;background:#111;color:#ddd}}
table{{border-collapse:collapse;width:100%}}th,td{{padding:.4rem .7rem;text-align:left;border-bottom:1px solid #333}}
th{{color:#999;font-weight:600}}tr.on td:first-child{{color:#5c5}}tr.off{{color:#777}}td:nth-child(3),td:nth-child(4){{font-family:monospace}}
</style></head><body><h1>Census</h1><p>{online} online / {len(rows)} known devices</p>
<table><tr><th></th><th>Name</th><th>IP</th><th>MAC</th><th>Vendor</th><th>Network</th><th>Source</th><th>Announces</th><th>Last seen</th></tr>
{body}</table></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        now = time.time()
        rows = snapshot(now)
        if self.path == "/metrics":
            self.reply(200, render_metrics(rows, now), "text/plain; version=0.0.4")
        elif self.path == "/devices":
            self.reply(200, json.dumps(rows, indent=2), "application/json")
        elif self.path == "/healthz":
            fresh = now - stats["last_scan"] < INTERVAL * 3
            self.reply(200 if fresh else 503, "ok\n" if fresh else "stale\n", "text/plain")
        elif self.path == "/":
            self.reply(200, render_html(rows, now), "text/html; charset=utf-8")
        else:
            self.reply(404, "not found\n", "text/plain")

    def reply(self, code, body, ctype):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    oui = load_oui()
    load_state()
    if MDNS:
        addrs = [addr for addr, _, _ in interfaces().values()]
        threading.Thread(target=lambda: _guard(mdns_listener, addrs), daemon=True).start()
    host, port = LISTEN.rsplit(":", 1)
    server = ThreadingHTTPServer((host, int(port)), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    log.info("serving on http://%s", LISTEN)
    while True:
        started = time.time()
        try:
            stats["errors"] = scan(oui)
            for source, err in stats["errors"].items():
                log.warning("%s: %s", source, err)
        except Exception:
            log.exception("scan failed")
        stats["scan_duration"] = time.time() - started
        stats["last_scan"] = time.time()
        save_state()
        time.sleep(max(1, INTERVAL - stats["scan_duration"]))


def _guard(fn, *args):
    try:
        fn(*args)
    except OSError as exc:
        log.warning("mDNS disabled: %s", exc)


if __name__ == "__main__":
    main()
