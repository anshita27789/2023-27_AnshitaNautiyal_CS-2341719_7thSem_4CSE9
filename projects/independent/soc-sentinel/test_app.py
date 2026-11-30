import unittest
from app import analyse

class SocSentinelTests(unittest.TestCase):
    def test_repeated_failures_create_alert(self):
        sample = "\n".join([
            "Nov 30 09:12:01 host sshd: Failed password for root from 203.0.113.20 port 1 ssh2",
            "Nov 30 09:12:08 host sshd: Failed password for root from 203.0.113.20 port 2 ssh2",
        ])
        total, failures, successes, rows, alerts = analyse(sample, threshold=2)
        self.assertEqual(total, 2)
        self.assertEqual(failures, 2)
        self.assertEqual(successes, 0)
        self.assertEqual(len(alerts), 1)
        self.assertTrue(rows[0]["alert"])

if __name__ == "__main__":
    unittest.main()
