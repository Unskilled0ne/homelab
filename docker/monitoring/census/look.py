#!/usr/bin/env python3
"""Look around: the networks this machine is on, who is on them, and the Wi-Fi nearby.

  look.py                 show everything
  look.py --scan          also list open ports on networks marked as yours
  look.py own IFACE       mark the network on IFACE as yours
  look.py disown IFACE    undo that

Nothing is probed on a network until it is marked with `own`. Other networks
only show what Census has already heard and what access points broadcast. The
mark is tied to the connection, address range and gateway MAC, so it does not
carry over to a different network that reuses the same range.
"""

import argparse
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
import urllib.request
import xml.etree.ElementTree as ET

import census

CENSUS_URL = os.environ.get("CENSUS_URL", "http://172.17.0.1:9330/devices")
OWNED_FILE = os.environ.get("LOOK_OWNED_FILE", os.path.expanduser("~/.config/census/owned.json"))
COLOURS = {"bold": "1", "dim": "2", "red": "31", "green": "32", "yellow": "33"}


def run(*cmd, timeout=60):
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=True)
    except FileNotFoundError:
        raise OSError(f"{cmd[0]} is not installed") from None
    except subprocess.TimeoutExpired:
        raise OSError(f"{cmd[0]} timed out") from None
    except subprocess.CalledProcessError as exc:
        raise OSError(f"{cmd[0]}: {exc.stderr.strip() or exc.returncode}") from None
    return done.stdout


# --- networks --------------------------------------------------------------

def gateway(iface):
    for route in json.loads(run("ip", "-j", "-4", "route", "show", "default", "dev", iface) or "[]"):
        if route.get("gateway"):
            return route["gateway"]
    return ""


def neighbour_mac(ip):
    for entry in json.loads(run("ip", "-j", "neigh", "show", ip) or "[]"):
        if entry.get("lladdr"):
            return entry["lladdr"].lower()
    return ""


def networks():
    found = []
    for iface, (addr, net, _) in census.interfaces().items():
        try:
            uuid = run("nmcli", "-g", "GENERAL.CON-UUID", "device", "show", iface).strip()
        except OSError:
            uuid = ""
        gw = gateway(iface)
        found.append({"interface": iface, "address": addr, "cidr": str(net), "gateway": gw,
                      "gateway_mac": neighbour_mac(gw) if gw else "", "connection": uuid})
    return found


def identity(net):
    return {k: net[k] for k in ("connection", "cidr", "gateway_mac")}


def load_owned(path=OWNED_FILE):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return []


def save_owned(owned, path=OWNED_FILE):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(owned, f, indent=2)


def ownable(net):
    """Why a network cannot be marked as owned, or an empty string."""
    if not net["connection"]:
        return "NetworkManager does not manage it, so it cannot be recognised later"
    if net["gateway"] and not net["gateway_mac"]:
        return "the gateway's MAC address is unknown, so it cannot be recognised later"
    if not census.sweep_targets(net["cidr"]):
        return f"{net['cidr']} is too large for a home network"
    return ""


# --- nearby Wi-Fi ----------------------------------------------------------

def parse_wifi(text):
    """Access points from `nmcli -t`, strongest first, grouped into networks."""
    grouped = {}
    for line in text.splitlines():
        cols = [c.replace("\\:", ":").replace("\\\\", "\\") for c in re.split(r"(?<!\\):", line)]
        if len(cols) != 6:
            continue
        active, ssid, bssid, freq, signal, security = cols
        mhz = int(freq.split()[0])
        net = grouped.setdefault((ssid, security), {
            "ssid": ssid, "security": security or "open", "signal": 0, "connected": False,
            "bands": set(), "access_points": []})
        net["signal"] = max(net["signal"], int(signal))
        net["connected"] |= active == "*"
        net["bands"].add("2.4" if mhz < 3000 else "5" if mhz < 5925 else "6")
        net["access_points"].append({"bssid": bssid.lower(), "mhz": mhz, "signal": int(signal)})
    for net in grouped.values():
        net["bands"] = sorted(net["bands"], key=float)
        net["access_points"].sort(key=lambda ap: -ap["signal"])
    return sorted(grouped.values(), key=lambda n: -n["signal"])


def nearby_wifi():
    return parse_wifi(run("nmcli", "-t", "-f", "IN-USE,SSID,BSSID,FREQ,SIGNAL,SECURITY",
                          "device", "wifi", "list", "--rescan", "auto"))


# --- devices ---------------------------------------------------------------

def known_devices():
    with urllib.request.urlopen(CENSUS_URL, timeout=5) as resp:
        return json.load(resp)


def parse_nmap(text):
    hosts = {}
    for host in ET.fromstring(text).iter("host"):
        ip = host.find("address[@addrtype='ipv4']").get("addr")
        ports = []
        for port in host.iter("port"):
            if port.find("state").get("state") != "open":
                continue
            service = port.find("service")
            info = service.attrib if service is not None else {}
            ports.append({"port": int(port.get("portid")), "service": info.get("name", "") + ("?" if info.get("method") == "table" else ""),
                          "version": " ".join(filter(None, (info.get("product"), info.get("version"))))})
        hosts[ip] = ports
    return hosts


def port_scan(net):
    """Open TCP ports of every live device on an owned network."""
    census.sweep(census.sweep_targets(net["cidr"], {net["address"]}))
    time.sleep(3)
    with open(census.ARP_FILE) as f:
        live = [ip for ip, _, iface in census.parse_arp(f.read()) if iface == net["interface"]]
    if not live:
        return {}
    return parse_nmap(run("nmap", "-Pn", "-n", "-sT", "-sV", "--top-ports", "1000", "-oX", "-", *live, timeout=900))


# --- output ----------------------------------------------------------------

def printable(value):
    """Names come from strangers' devices: drop anything that could drive the terminal."""
    return "".join(c if c.isprintable() else "?" for c in str(value))


def paint(text, *styles):
    if not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
        return text
    return "".join(f"\033[{COLOURS[s]}m" for s in styles) + text + "\033[0m"


def table(rows, headers):
    rows = [[printable(c) for c in row] for row in rows]
    widths = [min(38, max(len(r[i]) for r in [headers, *rows])) for i in range(len(headers))]
    for n, row in enumerate([headers, *rows]):
        line = "  " + "  ".join(c[:w].ljust(w) for c, w in zip(row, widths)).rstrip()
        print(paint(line, "dim") if n == 0 else line)


def show(report, everything):
    for net in report["networks"]:
        owned = paint("yours", "green") if net["owned"] else paint("not yours: listening only", "yellow")
        print(f"\n{paint(net['interface'], 'bold')}  {net['cidr']}  you are {net['address']}"
              + (f", gateway {net['gateway']}" if net["gateway"] else "") + f"  [{owned}]")
        shown = [d for d in net["devices"] if d["online"] or everything]
        if shown:
            table([("●" if d["online"] else "○", d.get("hostname") or "-", d["ip"], d.get("mac") or "-",
                    d.get("vendor") or "-", ", ".join(d.get("services") or [])) for d in shown],
                  ["", "NAME", "IP", "MAC", "VENDOR", "ANNOUNCES"])
        hidden = len(net["devices"]) - len(shown)
        if hidden:
            print(paint(f"  + {hidden} seen earlier, offline now (--all shows them)", "dim"))
        for ip, ports in net.get("ports", {}).items():
            print(f"  {paint(ip, 'bold')} open ports" + ("" if ports else ": none"))
            for p in ports:
                print(printable(f"    {p['port']:>5}  {p['service']}  {p['version']}").rstrip())
    print(f"\n{paint('Wi-Fi nearby', 'bold')}")
    table([("*" if w["connected"] else "", w["ssid"] or "(hidden)", f"{w['signal']}%", len(w["access_points"]),
            "/".join(w["bands"]) + " GHz", w["security"]) for w in report["wifi"]],
          ["", "NETWORK", "SIGNAL", "APS", "BAND", "SECURITY"])
    if any(w["connected"] and w["security"] == "open" for w in report["wifi"]):
        print(paint("  You are on an open network: use HTTPS or a VPN, others can read plain traffic.", "red"))
    for error in report["errors"]:
        print(paint(f"  ! {printable(error)}", "red"))


def build(scan):
    report = {"networks": networks(), "wifi": [], "errors": []}
    owned = load_owned()
    try:
        report["wifi"] = nearby_wifi()
    except OSError as exc:
        report["errors"].append(f"Wi-Fi: {exc}")
    try:
        devices = known_devices()
    except (OSError, ValueError) as exc:
        devices = []
        report["errors"].append(f"no device list, is Census running? {exc}")
    for net in report["networks"]:
        cidr = ipaddress.ip_network(net["cidr"])
        net["devices"] = [d for d in devices if d["interface"] == net["interface"]
                          and ipaddress.ip_address(d["ip"]) in cidr]
        net["owned"] = identity(net) in owned and not ownable(net)
        if scan and net["owned"]:
            try:
                net["ports"] = port_scan(net)
            except (OSError, ET.ParseError) as exc:
                report["errors"].append(f"{net['interface']}: port scan failed: {exc}")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", nargs="?", choices=("own", "disown"))
    parser.add_argument("interface", nargs="?")
    parser.add_argument("--scan", action="store_true", help="port-scan the networks marked as yours")
    parser.add_argument("--all", action="store_true", help="include devices that are offline now")
    parser.add_argument("--json", action="store_true", help="print the full report as JSON")
    args = parser.parse_args()

    if args.action:
        net = next((n for n in networks() if n["interface"] == args.interface), None)
        if net is None:
            parser.error(f"no active network on {args.interface}")
        owned = [o for o in load_owned() if o != identity(net)]
        if args.action == "own":
            reason = ownable(net)
            if reason:
                sys.exit(f"Not marking {args.interface}: {reason}.")
            owned.append(identity(net))
        save_owned(owned)
        print(f"{args.interface} ({net['cidr']}): {'marked as yours' if args.action == 'own' else 'no longer marked'}")
        return
    report = build(args.scan)
    if args.scan and not any(n["owned"] for n in report["networks"]):
        report["errors"].append("nothing scanned: mark a network as yours first with `look.py own IFACE`")
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        show(report, args.all)


if __name__ == "__main__":
    main()
