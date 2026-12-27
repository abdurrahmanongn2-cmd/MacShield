import unittest
import sys
import os

sys.path.insert(
    0,
    os.path.abspath(
        os.path.join(os.path.dirname(__file__), "../src")
    )
)

from risk_analyzer import analyze_port


class TestRiskAnalyzer(unittest.TestCase):

    def test_postgres_localhost(self):
        result = analyze_port(5432, "postgres")
        self.assertEqual(result[0], "LOW")

    def test_insecure_ports(self):
        result = analyze_port(21, "ftp")
        self.assertEqual(result[0], "HIGH")

    def test_ssh_port(self):
        result = analyze_port(22, "ssh")
        self.assertEqual(result[0], "REVIEW")

    def test_unknown_service(self):
        result = analyze_port(9000, "unknown")
        self.assertEqual(result[0], "INFO")


if __name__ == "__main__":
    unittest.main()