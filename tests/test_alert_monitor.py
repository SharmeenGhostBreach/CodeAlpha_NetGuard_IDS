import json
import tempfile
import unittest
from pathlib import Path

from scripts.alert_monitor import create_incident, record_event


class TestAlertMonitor(unittest.TestCase):

    def setUp(self):
        self.event = {
            "timestamp": "2026-12-01T16:15:14.411598+0530",
            "event_type": "alert",
            "src_ip": "10.0.2.15",
            "dest_ip": "192.168.1.1",
            "src_port": 56742,
            "dest_port": 53,
            "proto": "UDP",
            "app_proto": "dns",
            "dns": {
                "queries": [
                    {"rrname": "netguard-lab-test.example"}
                ]
            },
            "alert": {
                "signature_id": 1000001,
                "signature": "NETGUARD LAB - Controlled DNS test detected",
                "severity": 3,
                "action": "allowed"
            }
        }

    def test_incident_priority(self):
        incident = create_incident(self.event)
        self.assertEqual(incident["priority"], "MEDIUM")

    def test_incident_details(self):
        incident = create_incident(self.event)
        self.assertEqual(incident["signature_id"], 1000001)
        self.assertEqual(incident["source_ip"], "10.0.2.15")
        self.assertEqual(
            incident["dns_queries"],
            ["netguard-lab-test.example"]
        )

    def test_critical_priority(self):
        event = self.event.copy()
        event["alert"] = {**self.event["alert"], "severity": 1}
        self.assertEqual(create_incident(event)["priority"], "CRITICAL")

    def test_high_priority(self):
        event = self.event.copy()
        event["alert"] = {**self.event["alert"], "severity": 2}
        self.assertEqual(create_incident(event)["priority"], "HIGH")

    def test_alert_recording(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "incidents.jsonl"
            record_event(self.event, output)

            with output.open(encoding="utf-8") as file:
                saved = json.loads(file.readline())

            self.assertEqual(saved["signature_id"], 1000001)
            self.assertEqual(saved["response_status"],
                             "RECORDED_FOR_ANALYST_REVIEW")


if __name__ == "__main__":
    unittest.main()
