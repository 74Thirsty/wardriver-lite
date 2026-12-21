"""Unit tests for the safe, read-only integrations module."""
import os
import unittest
from unittest.mock import patch

import wardriver_integrations as integrations


class NetworkSummaryTests(unittest.TestCase):
    def test_summary_excludes_identifiers_and_secrets(self):
        rows = [{
            "ssid": "private-network-name",
            "bssid": "aa:bb:cc:dd:ee:ff",
            "security": "WPA2",
            "signal_percent": 80,
            "password": "do-not-send",
            "secret": "do-not-send-either",
        }]
        summary = integrations.summarize_networks(
            rows, {"ssid": "private-network-name", "mac": "aa:bb", "signal_dbm": -55}
        )
        encoded = str(summary)
        self.assertNotIn("private-network-name", encoded)
        self.assertNotIn("aa:bb", encoded)
        self.assertNotIn("do-not-send", encoded)
        self.assertEqual(summary["network_count"], 1)
        self.assertEqual(summary["security_category_counts"], {"WPA2": 1})
        self.assertEqual(summary["signal_percent"]["mean"], 80)

    def test_empty_summary(self):
        summary = integrations.summarize_networks([])
        self.assertEqual(summary["network_count"], 0)
        self.assertIsNone(summary["signal_percent"]["mean"])


class ToolInventoryTests(unittest.TestCase):
    @patch.object(integrations.shutil, "which", return_value=None)
    def test_missing_tools_are_reported_without_execution(self, which):
        result = integrations.detect_hashcat_hcxtools()
        self.assertEqual(len(result), 5)
        self.assertTrue(all(item["status"] == "not found" for item in result.values()))
        which.assert_called()

    @patch.dict(os.environ, {}, clear=True)
    def test_ai_is_disabled_without_environment_key(self):
        self.assertFalse(integrations.ai_is_configured())
        answer = integrations.ask_ai_network_advisor("Review my Wi-Fi", [])
        self.assertIn("not configured", answer)

    @patch.dict(os.environ, {"WARDRIVER_AI_API_KEY": "test-key", "WARDRIVER_AI_MODEL": "test-model"}, clear=True)
    @patch.object(integrations.urllib.request, "urlopen")
    def test_ai_request_sends_aggregate_summary_not_identifiers(self, urlopen):
        class FakeResponse:
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def read(self, limit):
                return b'{"choices":[{"message":{"content":"Use WPA3 where supported."}}]}'

        urlopen.return_value = FakeResponse()
        rows = [{
            "ssid": "private-ssid",
            "bssid": "aa:bb:cc:dd:ee:ff",
            "security": "WPA2",
            "signal_percent": 72,
            "password": "never-send-this",
        }]
        answer = integrations.ask_ai_network_advisor(
            "How can I improve security?", rows, {"ssid": "private-ssid"}
        )
        self.assertIn("WPA3", answer)
        request = urlopen.call_args.args[0]
        body = request.data.decode("utf-8")
        self.assertNotIn("private-ssid", body)
        self.assertNotIn("aa:bb:cc:dd:ee:ff", body)
        self.assertNotIn("never-send-this", body)
        self.assertEqual(request.get_header("Authorization"), "Bearer test-key")


if __name__ == "__main__":
    unittest.main()
