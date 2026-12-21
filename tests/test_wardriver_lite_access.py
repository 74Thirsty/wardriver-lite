import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import wardriver_lite_access as access


class AccessControlTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.dir_patch = patch.object(access, "STATE_DIR", root)
        self.file_patch = patch.object(access, "STATE_FILE", root / "access.json")
        self.dir_patch.start()
        self.file_patch.start()

    def tearDown(self):
        self.file_patch.stop()
        self.dir_patch.stop()
        self.temp.cleanup()

    def test_hidden_trigger_is_exact_lowercase_phrase(self):
        self.assertEqual(access.TRIGGER, "freewifi")

    def test_password_verifier_round_trip(self):
        self.assertFalse(access.password_configured())
        access.set_admin_password("a-long-test-password-2026")
        self.assertTrue(access.password_configured())
        self.assertTrue(access.verify_admin_password("a-long-test-password-2026"))
        self.assertFalse(access.verify_admin_password("wrong-password"))

    def test_short_password_rejected(self):
        with self.assertRaises(access.AccessError):
            access.set_admin_password("too-short")

    def test_lockout_after_five_failures(self):
        access.set_admin_password("a-long-test-password-2026")
        for _ in range(access.MAX_FAILURES):
            self.assertFalse(access.verify_admin_password("incorrect-password"))
        with self.assertRaises(access.AccessError):
            access.verify_admin_password("a-long-test-password-2026")

    def test_activation_fails_closed_without_https_service(self):
        with patch.dict(os.environ, {"WARDRIVER_LICENSE_API": "http://localhost:8080"}):
            with self.assertRaises(access.AccessError):
                access.activate_product_key("WL-TEST-KEY")


if __name__ == "__main__":
    unittest.main()
