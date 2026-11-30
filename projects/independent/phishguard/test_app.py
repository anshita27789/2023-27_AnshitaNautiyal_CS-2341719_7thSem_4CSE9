import unittest
from app import score_url

class PhishGuardTests(unittest.TestCase):
    def test_plain_http_adds_risk(self):
        result = score_url("http://example.com")
        self.assertGreaterEqual(result["score"], 15)

    def test_https_domain_without_signals(self):
        result = score_url("https://example.org")
        self.assertEqual(result["score"], 0)

    def test_ip_host_adds_risk(self):
        result = score_url("http://192.0.2.10")
        self.assertTrue(any("IP address" in reason for reason in result["reasons"]))

if __name__ == "__main__":
    unittest.main()
