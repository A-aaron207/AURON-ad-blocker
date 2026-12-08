import os
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import adblock
import app as web_app


class PiAdblockTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.orig_state = adblock._STATE_FILE
        adblock._STATE_FILE = os.path.join(self.tmp_dir.name, "adblock_state.json")
        web_app.app.config["TESTING"] = True
        self.client = web_app.app.test_client()

    def tearDown(self):
        adblock._STATE_FILE = self.orig_state
        self.tmp_dir.cleanup()

    def test_domain_normalization_and_parsing(self):
        self.assertEqual(adblock.normalize_domain("https://Ads.Example.com/banner"), "ads.example.com")
        self.assertEqual(adblock.normalize_domain("localhost"), "")
        parsed = adblock.parse_blocklist_text(
            "# comment\n0.0.0.0 doubleclick.net\n127.0.0.1 tracker.example.org\n0.0.0.0 localhost\n"
        )
        self.assertEqual(parsed, {"doubleclick.net", "tracker.example.org"})

    def test_api_routes_and_rules(self):
        with patch.object(adblock, "_sudo_write_file", return_value=True), \
             patch.object(adblock, "is_dnsmasq_active", return_value=True), \
             patch("adblock.subprocess.run") as m_run:
            m_run.return_value = MagicMock(returncode=0, stdout="192.168.1.50", stderr="")

            r_idx = self.client.get("/")
            self.assertEqual(r_idx.status_code, 200)

            r_st = self.client.get("/api/status")
            self.assertEqual(r_st.status_code, 200)
            self.assertTrue(r_st.get_json()["data"]["dnsmasq_running"])

            r_blk = self.client.post("/api/domain", json={"action": "block", "domain": "ads.test.com"})
            self.assertEqual(r_blk.status_code, 200)
            self.assertIn("ads.test.com", r_blk.get_json()["adblock"]["blacklist"])

            r_alw = self.client.post("/api/domain", json={"action": "allow", "domain": "ads.test.com"})
            self.assertEqual(r_alw.status_code, 200)
            self.assertIn("ads.test.com", r_alw.get_json()["adblock"]["whitelist"])

            r_up = self.client.post("/api/upstream", json={"upstream": "quad9"})
            self.assertEqual(r_up.status_code, 200)
            self.assertEqual(r_up.get_json()["data"]["upstream"], "quad9")

            r_pause = self.client.post("/api/toggle", json={"pause_minutes": 5})
            self.assertEqual(r_pause.status_code, 200)
            self.assertGreater(r_pause.get_json()["data"]["paused_seconds"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
