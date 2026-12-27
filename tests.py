import unittest
from unittest.mock import patch
import server


class Checks(unittest.TestCase):
    def test_preview(self):
        rows = server.parse("8.8.8.8,8.8.8.8 ::ffff:808:808; 10.1.1.1 ::1 bad 224.0.0.1 2606:4700:4700::1111")
        self.assertEqual([r["status"] for r in rows],
                         ["Ready", "Non-public", "Non-public", "Invalid", "Non-public", "Ready"])

    @patch.object(server, "KEY", "test")
    @patch.object(server.http.client, "HTTPSConnection")
    def test_lookup(self, https):
        response = https.return_value.getresponse.return_value
        response.status = 200
        response.read.return_value = b'{"data":{"attributes":{"last_analysis_stats":{"malicious":3}}}}'
        self.assertEqual(server.lookup("8.8.8.8")["malicious"], 3)
        self.assertGreater(server.lookup("8.8.8.8")["wait"], 0)
        response.status = 429
        self.assertTrue(server.report("8.8.8.8")["stop"])


unittest.main()
