"""Unit tests for defensive wireless assessment reporting."""
import unittest

import wardriver_assessment as assessment


class AssessmentTests(unittest.TestCase):
    def test_open_network_is_high(self):
        findings = assessment.assess_networks([{
            "ssid": "Guest", "bssid": "aa:bb", "security": "Open",
            "signal_percent": 60, "channel": 6,
        }])
        self.assertTrue(any(f["id"] == "OPEN_NETWORK" and f["severity"] == "high"
                            for f in findings))

    def test_wep_is_critical(self):
        findings = assessment.assess_networks([{
            "ssid": "Old", "bssid": "aa:bb", "security": "WEP",
            "signal_percent": 50, "channel": 1,
        }])
        self.assertTrue(any(f["id"] == "WEP_NETWORK" and f["severity"] == "critical"
                            for f in findings))

    def test_duplicate_ssid_flagged(self):
        findings = assessment.assess_networks([
            {"ssid": "Corp", "bssid": "aa:bb", "security": "WPA2", "signal_percent": 70, "channel": 1},
            {"ssid": "Corp", "bssid": "cc:dd", "security": "WPA2", "signal_percent": 65, "channel": 6},
        ])
        self.assertTrue(any(f["id"] == "DUPLICATE_SSID" for f in findings))

    def test_markdown_report_contains_findings(self):
        findings = assessment.assess_networks([{
            "ssid": "Guest", "bssid": "aa:bb", "security": "Open",
            "signal_percent": 60, "channel": 6,
        }])
        report = assessment.render_markdown_report(findings)
        self.assertIn("OPEN_NETWORK", report)
        self.assertIn("Recommendation", report)


if __name__ == "__main__":
    unittest.main()
