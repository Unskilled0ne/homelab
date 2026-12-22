import socket
import struct
import unittest

import census

ARP = """IP address       HW type     Flags       HW address            Mask     Device
10.42.0.161      0x1         0x2         d8:3a:dd:55:7f:a0     *        enp4s0
10.17.0.9        0x1         0x2         50:91:E3:C9:65:A3     *        wlan0
10.17.0.20       0x1         0x0         00:00:00:00:00:00     *        wlan0
172.18.0.5       0x1         0x2         02:42:ac:12:00:05     *        br-f7a555cfb67c
"""


def mdns_response(name, ip):
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    header = struct.pack("!6H", 0, 0x8400, 0, 1, 0, 0)
    record = labels + struct.pack("!HHIH", 1, 0x8001, 120, 4) + socket.inet_aton(ip)
    return header + record


class CensusTest(unittest.TestCase):
    def setUp(self):
        census.devices.clear()
        census.mdns_names.clear()
        census.mdns_services.clear()

    def test_arp_keeps_complete_entries_off_docker_bridges(self):
        self.assertEqual(census.parse_arp(ARP), [
            ("10.42.0.161", "d8:3a:dd:55:7f:a0", "enp4s0"),
            ("10.17.0.9", "50:91:e3:c9:65:a3", "wlan0"),
        ])

    def test_vendor_lookup_and_randomised_macs(self):
        oui = {"d8:3a:dd": "Raspberry Pi Trading Ltd"}
        self.assertEqual(census.vendor_for("d8:3a:dd:55:7f:a0", oui), "Raspberry Pi Trading Ltd")
        self.assertEqual(census.vendor_for("ae:12:34:56:78:9a", oui), "Private (randomised MAC)")
        self.assertEqual(census.vendor_for("", oui), "")

    def test_sweep_refuses_large_networks(self):
        self.assertEqual(census.sweep_targets("10.17.0.0/21"), [])
        self.assertEqual(len(census.sweep_targets("10.42.0.0/24", own={"10.42.0.1"})), 253)

    def test_mdns_a_record_gives_a_name(self):
        self.assertEqual(census.parse_mdns(mdns_response("living-room-tv.local", "10.17.0.9")),
                         {"10.17.0.9": "living-room-tv"})

    def test_mdns_services_from_ptr_records(self):
        def ptr(name, target, ttl=120):
            def encode(n):
                return b"".join(bytes([len(p)]) + p.encode() for p in n.split(".")) + b"\x00"
            rdata = encode(target)
            return encode(name) + struct.pack("!HHIH", 12, 1, ttl, len(rdata)) + rdata
        records = [ptr("_ipp._tcp.local", "Office._ipp._tcp.local"),
                   ptr("_services._dns-sd._udp.local", "_airplay._tcp.local"),
                   ptr("_ssh._tcp.local", "gone._ssh._tcp.local", ttl=0),
                   ptr("9.0.17.10.in-addr.arpa", "printer.local")]
        data = struct.pack("!6H", 0, 0x8400, 0, len(records), 0, 0) + b"".join(records)
        self.assertEqual(census.parse_mdns_services(data), {"ipp", "airplay"})

    def test_mdns_queries_are_ignored(self):
        query = struct.pack("!6H", 0, 0, 1, 0, 0, 0) + b"\x05_http\x04_tcp\x05local\x00" + struct.pack("!HH", 12, 1)
        self.assertEqual(census.parse_mdns(query), {})

    def test_tailscale_peers_with_last_seen(self):
        status = {
            "Self": {"ID": "n1", "HostName": "archlinux", "TailscaleIPs": ["100.99.161.70", "fd7a::1"], "OS": "linux"},
            "Peer": {"k": {"ID": "n2", "HostName": "scaleless", "TailscaleIPs": ["100.102.215.82"],
                           "Online": False, "OS": "linux", "LastSeen": "2026-12-01T00:00:00Z"}},
        }
        rows = census.tailscale_devices(status, now=2e9)
        self.assertEqual([(r["hostname"], r["ip"], r["seen"]) for r in rows],
                         [("archlinux", "100.99.161.70", 2e9), ("scaleless", "100.102.215.82", 1796083200.0)])

    def test_merge_tracks_first_and_last_seen_and_drops_ip_only_duplicates(self):
        census.merge([{"id": "ip:10.17.0.9", "ip": "10.17.0.9", "mac": "", "network": "wifi", "seen": 100}], 100)
        census.merge([{"id": "mac:aa", "ip": "10.17.0.9", "mac": "aa", "network": "wifi", "seen": 200}], 200)
        census.merge([{"id": "mac:aa", "ip": "10.17.0.9", "mac": "aa", "network": "wifi", "seen": 300}], 300)
        self.assertEqual(list(census.devices), ["mac:aa"])
        self.assertEqual((census.devices["mac:aa"]["first_seen"], census.devices["mac:aa"]["last_seen"]), (200, 300))

    def test_merge_keeps_one_entry_when_only_mdns_still_sees_a_device(self):
        by_mac = {"id": "mac:aa", "ip": "10.17.0.9", "mac": "aa", "network": "wifi", "seen": 100}
        by_ip = {"id": "ip:10.17.0.9", "ip": "10.17.0.9", "mac": "", "network": "wifi"}
        census.merge([by_mac], 100)
        census.merge([dict(by_ip, seen=200)], 200)
        self.assertEqual([(k, d["mac"], d["last_seen"]) for k, d in census.devices.items()], [("mac:aa", "aa", 200)])
        much_later = 201 + census.OFFLINE_AFTER
        census.merge([dict(by_ip, seen=much_later)], much_later)
        self.assertEqual(sorted(census.devices), ["ip:10.17.0.9", "mac:aa"])

    def test_offline_after_threshold(self):
        census.merge([{"id": "mac:aa", "ip": "10.17.0.9", "mac": "aa", "network": "wifi", "seen": 1000}], 1000)
        self.assertTrue(census.snapshot(1000 + census.OFFLINE_AFTER)[0]["online"])
        self.assertFalse(census.snapshot(1001 + census.OFFLINE_AFTER)[0]["online"])

    def test_metrics_escape_labels(self):
        census.merge([{"id": "mac:aa", "ip": "10.17.0.9", "mac": "aa", "hostname": 'Bob\'s "TV"',
                       "network": "wifi", "seen": 1000}], 1000)
        text = census.render_metrics(census.snapshot(1000), 1000)
        self.assertIn('hostname="Bob\'s \\"TV\\""', text)
        self.assertIn('census_devices{network="wifi",state="online"} 1', text)

    def test_html_escapes_device_names(self):
        census.merge([{"id": "mac:aa", "ip": "10.17.0.9", "mac": "aa", "hostname": "<script>",
                       "network": "wifi", "seen": 1000}], 1000)
        page = census.render_html(census.snapshot(1000), 1000)
        self.assertNotIn("<script>", page)
        self.assertIn("&lt;script&gt;", page)


if __name__ == "__main__":
    unittest.main()
