import unittest

import herald


class RoutingTest(unittest.TestCase):
    def setUp(self):
        herald.recent.clear()

    def channels(self, messages):
        return [channel for channel, _ in messages]

    def test_alertmanager_critical_with_channel_goes_to_both(self):
        payload = {"alerts": [{"status": "firing", "labels": {
            "alertname": "BackupFailed", "severity": "critical", "channel": "estus-flask"}}]}
        self.assertEqual(self.channels(herald.from_alertmanager(payload)), ["estus-flask", "you-died"])

    def test_alertmanager_warning_without_channel_is_hollowing(self):
        payload = {"alerts": [{"status": "firing", "labels": {"alertname": "DiskSpaceLow", "severity": "warning"}}]}
        self.assertEqual(self.channels(herald.from_alertmanager(payload)), ["hollowing"])

    def test_alertmanager_resolved_lights_the_bonfire(self):
        payload = {"alerts": [{"status": "resolved", "labels": {"alertname": "TargetDown", "severity": "critical"}}]}
        self.assertEqual(self.channels(herald.from_alertmanager(payload)), ["bonfire-lit"])

    def test_wazuh_workstation_detection_is_an_invasion(self):
        alert = {"rule": {"id": "100320", "level": 10, "groups": ["falco"],
                          "mitre": {"id": ["T1003.008"]}}, "agent": {"name": "workstation"}}
        self.assertEqual(self.channels(herald.from_wazuh(alert)), ["dark-spirit-invaded"])

    def test_wazuh_falco_alert_uses_rule_name_as_title(self):
        alert = {"rule": {"id": "100320", "level": 10, "description": "Falco: 2026-12-01 long output"},
                 "agent": {"name": "workstation"},
                 "data": {"rule": "Read sensitive file untrusted", "output": "file=/etc/shadow"}}
        (_, body), = herald.from_wazuh(alert)
        self.assertEqual((body["title"], body["description"]), ("Falco: Read sensitive file untrusted", "file=/etc/shadow"))

    def test_wazuh_sensor_alert_goes_to_sentinels(self):
        alert = {"rule": {"id": "100210", "level": 10, "groups": ["suricata"]}, "agent": {"name": "scaleless"}}
        self.assertEqual(self.channels(herald.from_wazuh(alert)), ["sentinels-of-anor-londo"])

    def test_wazuh_low_level_is_dropped(self):
        alert = {"rule": {"id": "5760", "level": 5}, "agent": {"name": "workstation"}}
        self.assertEqual(herald.from_wazuh(alert), [])

    def test_wazuh_duplicates_are_suppressed(self):
        alert = {"rule": {"id": "100320", "level": 10}, "agent": {"name": "workstation"}}
        herald.from_wazuh(alert)
        self.assertEqual(herald.from_wazuh(alert), [])

    def test_crowdsec_splits_honeypot_from_other_bans(self):
        alerts = [
            {"scenario": "homelab/shadowpot-touch", "source": {"ip": "45.155.205.233"}},
            {"scenario": "crowdsecurity/http-probing", "source": {"ip": "45.155.205.234"}},
        ]
        self.assertEqual(self.channels(herald.from_crowdsec(alerts)), ["mimic-chests", "forest-hunters"])

    def test_apprise_failure_is_red(self):
        (channel, body), = herald.from_apprise({"title": "deploy", "body": "x", "type": "failure"})
        self.assertEqual((channel, body["color"]), ("andre-of-astora", herald.FAILURE_COLOUR))

    def test_event_rejects_unknown_channel(self):
        with self.assertRaises(ValueError):
            herald.from_event({"channel": "blighttown"})

    def test_embed_limits(self):
        _, body = herald.embed("hollowing", "t" * 400, "d" * 5000, [("f", "v" * 2000)])
        self.assertEqual((len(body["title"]), len(body["fields"][0]["value"])), (256, 1024))


if __name__ == "__main__":
    unittest.main()
