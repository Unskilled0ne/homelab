import unittest
from unittest import mock

import look

WIFI = r"""*:HomeNet:02\:00\:00\:00\:00\:01:5300 MHz:61:
 :HomeNet:02\:00\:00\:00\:00\:02:2412 MHz:74:
 :cafe\:guest:02\:00\:00\:00\:00\:03:5660 MHz:40:WPA2 802.1X
"""

NMAP = """<nmaprun><host><address addr="10.42.0.161" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="10.0"/></port>
<port protocol="tcp" portid="9100"><state state="open"/><service name="jetdirect" method="table"/></port>
<port protocol="tcp" portid="80"><state state="closed"/></port></ports></host></nmaprun>"""

LAN = {"interface": "enp4s0", "address": "10.42.0.1", "cidr": "10.42.0.0/24", "gateway": "",
       "gateway_mac": "", "connection": "uuid-1"}
SHARED = {"interface": "wlan0", "address": "10.99.2.111", "cidr": "10.99.0.0/21", "gateway": "10.99.0.9",
          "gateway_mac": "02:00:00:00:00:09", "connection": "uuid-2"}


class LookTest(unittest.TestCase):
    def build(self, nets, owned):
        with mock.patch.multiple(look, networks=lambda: [dict(n) for n in nets], load_owned=lambda: owned,
                                 nearby_wifi=list, known_devices=list,
                                 port_scan=mock.DEFAULT) as mocks:
            mocks["port_scan"].return_value = {}
            look.build(scan=True)
            return [call.args[0]["interface"] for call in mocks["port_scan"].call_args_list]

    def test_access_points_are_grouped_into_networks(self):
        home, cafe = look.parse_wifi(WIFI)
        self.assertEqual((home["ssid"], home["signal"], home["connected"], home["security"], home["bands"]),
                         ("HomeNet", 74, True, "open", ["2.4", "5"]))
        self.assertEqual([ap["signal"] for ap in home["access_points"]], [74, 61])
        self.assertEqual((cafe["ssid"], cafe["access_points"][0]["bssid"]), ("cafe:guest", "02:00:00:00:00:03"))

    def test_only_open_ports_are_reported(self):
        self.assertEqual(look.parse_nmap(NMAP), {
            "10.42.0.161": [{"port": 22, "service": "ssh", "version": "OpenSSH 10.0"},
                            {"port": 9100, "service": "jetdirect?", "version": ""}]})

    def test_only_owned_networks_are_scanned(self):
        self.assertEqual(self.build([LAN, SHARED], []), [])
        self.assertEqual(self.build([LAN, SHARED], [look.identity(LAN)]), ["enp4s0"])

    def test_same_range_behind_another_gateway_is_not_owned(self):
        home = dict(LAN, cidr="192.168.1.0/24", gateway="192.168.1.1", gateway_mac="aa:aa:aa:aa:aa:aa")
        cafe = dict(home, gateway_mac="bb:bb:bb:bb:bb:bb")
        self.assertEqual(self.build([cafe], [look.identity(home)]), [])

    def test_large_networks_are_never_scanned(self):
        self.assertIn("too large", look.ownable(SHARED))
        self.assertEqual(self.build([SHARED], [look.identity(SHARED)]), [])

    def test_escape_sequences_in_names_are_stripped(self):
        self.assertEqual(look.printable("tv\x1b[2J"), "tv?[2J")


if __name__ == "__main__":
    unittest.main()
