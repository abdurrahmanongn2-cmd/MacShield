import unittest
import sys
import os

sys.path.insert(
    0,
    os.path.abspath(
        os.path.join(os.path.dirname(__file__), "../src")
    )
)

from security_score import calculate_security_score


class TestSecurityScore(unittest.TestCase):

    def test_perfect_score(self):
        result = calculate_security_score([], "ACTIVE")
        self.assertEqual(result["score"], 100)

    def test_review_port(self):
        findings = [
            {"port": 5000, "risk": "REVIEW"}
        ]

        result = calculate_security_score(findings, "ACTIVE")
        self.assertEqual(result["score"], 90)

    def test_disabled_firewall(self):
        result = calculate_security_score([], "DISABLED")
        self.assertEqual(result["score"], 85)

    def test_combined_deductions(self):
        findings = [
            {"port": 5000, "risk": "REVIEW"},
            {"port": 21, "risk": "HIGH"}
        ]

        result = calculate_security_score(findings, "DISABLED")
        self.assertEqual(result["score"], 50)

    def test_score_never_below_zero(self):
        findings = [
            {"port": port, "risk": "HIGH"}
            for port in range(10)
        ]

        result = calculate_security_score(findings, "DISABLED")
        self.assertEqual(result["score"], 0)


if __name__ == "__main__":
    unittest.main()