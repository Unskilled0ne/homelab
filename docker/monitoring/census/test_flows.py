import json
import unittest

import flows


def conn(ts=1000, src="10.42.0.161", dst="10.42.0.1", port=3100, state="SF", **extra):
    return json.dumps({"ts": ts, "id.orig_h": src, "id.orig_p": 40000, "id.resp_h": dst, "id.resp_p": port,
                       "proto": "tcp", "conn_state": state, "orig_pkts": 3, "resp_pkts": 2,
                       "orig_ip_bytes": 300, "resp_ip_bytes": 200, **extra})


class FlowsTest(unittest.TestCase):
    def setUp(self):
        self.flows = flows.Flows()

    def test_repeat_connections_become_one_conversation(self):
        for line in (conn(ts=1000), conn(ts=1010, state="REJ"), conn(ts=1020, port=22)):
            self.assertTrue(self.flows.feed(line))
        rows = self.flows.summary(1030)["windows"]["1h"]
        self.assertEqual(len(rows), 2)
        self.assertEqual((rows[0]["connections"], rows[0]["pkts_out"], rows[0]["pkts_in"]), (2, 6, 4))
        self.assertEqual(rows[0]["results"], {"ok": 1, "refused": 1})
        self.assertEqual(rows[0]["last"], 1010)

    def test_windows_drop_old_connections(self):
        self.flows.feed(conn(ts=1000))
        summary = self.flows.summary(1000 + 7200)
        self.assertEqual(len(summary["windows"]["1h"]), 0)
        self.assertEqual(len(summary["windows"]["24h"]), 1)

    def test_results_in_plain_words(self):
        self.assertEqual(flows.result("S0", "10.42.0.1"), "no answer")
        self.assertEqual(flows.result("S0", "224.0.0.251"), "announcement")
        self.assertEqual(flows.result("S0", "ff02::fb"), "announcement")
        self.assertEqual(flows.result("OTH", "10.42.0.1"), "partial")

    def test_dns_answers_name_only_addresses_that_appear(self):
        self.flows.feed(json.dumps({"ts": 1, "query": "example.org", "answers": ["cdn.example.org", "192.0.2.7"]}))
        self.flows.feed(json.dumps({"ts": 1, "query": "unused.org", "answers": ["192.0.2.8"]}))
        self.flows.feed(conn(dst="192.0.2.7"))
        self.assertEqual(self.flows.summary(1001)["names"], {"192.0.2.7": "example.org"})

    def test_a_port_scan_is_one_row(self):
        for port in range(1, 101):
            self.flows.feed(conn(port=port, state="REJ"))
        self.flows.feed(conn(port=3100))
        rows = self.flows.summary(1001)["windows"]["1h"]
        self.assertEqual([(r["port"], r.get("ports"), r["connections"]) for r in rows], [(0, 100, 100), (3100, None, 1)])

    def test_bad_lines_are_skipped(self):
        for line in ("", "#fields ts", "[]", '{"ts": 1}', conn(dst="nonsense")):
            self.assertFalse(self.flows.feed(line))


if __name__ == "__main__":
    unittest.main()
