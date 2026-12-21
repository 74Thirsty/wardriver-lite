"""Tests for local proxy profile management and endpoint validation."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock

import proxy_chain


class ProxyProfileTests(unittest.TestCase):
    def test_endpoint_validation_normalizes_protocol(self):
        row = proxy_chain.validate_endpoint({
            "name": "Local", "protocol": "socks5", "host": "127.0.0.1",
            "port": "9050", "enabled": True,
        })
        self.assertEqual(row["protocol"], "SOCKS5")
        self.assertEqual(row["port"], 9050)
        self.assertNotIn("password", row)

    def test_rejects_invalid_protocol_and_port(self):
        with self.assertRaises(ValueError):
            proxy_chain.validate_endpoint({"protocol": "SOCKS6", "host": "localhost", "port": 9})
        with self.assertRaises(ValueError):
            proxy_chain.validate_endpoint({"protocol": "HTTP", "host": "localhost", "port": 70000})

    def test_profile_round_trip_and_secret_exclusion(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "profiles.json"
            data = {"active_profile": "Home", "profiles": {"Home": [{
                "name": "Loopback", "protocol": "SOCKS5", "host": "127.0.0.1",
                "port": 9050, "enabled": True, "password": "must-not-persist",
            }]}}
            proxy_chain.save_profiles(path, data)
            raw = path.read_text()
            loaded = proxy_chain.load_profiles(path)
            self.assertNotIn("must-not-persist", raw)
            self.assertEqual(loaded["active_profile"], "Home")
            self.assertEqual(loaded["profiles"]["Home"][0]["port"], 9050)

    def test_enabled_chain_preserves_order_and_filters_disabled(self):
        rows = [
            {"protocol": "HTTP", "host": "proxy-a.example", "port": 8080},
            {"protocol": "SOCKS5", "host": "proxy-b.example", "port": 1080, "enabled": False},
        ]
        chain = proxy_chain.enabled_chain(rows)
        self.assertEqual([row["host"] for row in chain], ["proxy-a.example"])

    @patch.object(proxy_chain.socket, "create_connection")
    def test_probe_reports_latency_for_reachable_endpoint(self, connect):
        sock = MagicMock()
        connect.return_value = sock
        result = proxy_chain.probe_endpoint({
            "protocol": "HTTP", "host": "127.0.0.1", "port": 8080,
        })
        self.assertEqual(result["status"], "reachable")
        connect.assert_called_once()


if __name__ == "__main__":
    unittest.main()
