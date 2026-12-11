"""Sanitized legacy fixtures for the unified diagnostic result contract."""
import json
import unittest
from pathlib import Path

from netlab.results import normalize_result, validate_result


FIXTURE_PATH = Path(__file__).parent / "fixtures" / "diagnostic_results_v1.json"
EXPECTED_ACTIONS = {
    "discovery",
    "latency",
    "dns",
    "traceroute",
    "throughput",
    "internet",
    "receiver",
    "wifi",
    "snmp",
    "capture",
    "cellular",
    "coverage_sample",
    "usage",
    "doctor",
    "pcap_analysis",
}


class DiagnosticFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.document = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
        cls.fixtures = cls.document["fixtures"]

    def test_fixture_catalog_covers_all_current_actions(self):
        self.assertEqual(
            {fixture["action"] for fixture in self.fixtures},
            EXPECTED_ACTIONS,
        )
        self.assertEqual(len(self.fixtures), len(EXPECTED_ACTIONS))

    def test_every_fixture_normalizes_and_validates(self):
        for fixture in self.fixtures:
            with self.subTest(action=fixture["action"]):
                context = {
                    key: fixture[key]
                    for key in (
                        "status", "platform", "target", "limitations",
                    )
                    if key in fixture
                }
                result = normalize_result(
                    fixture["action"],
                    fixture["legacy_data"],
                    context,
                )
                self.assertTrue(validate_result(result))
                self.assertEqual(
                    result["legacy"]["data"],
                    fixture["legacy_data"],
                )
                self.assertEqual(result["action"], fixture["action"])

    def test_platform_limited_examples_are_explicit(self):
        by_action = {fixture["action"]: fixture for fixture in self.fixtures}
        self.assertEqual(by_action["capture"]["status"], "unavailable")
        self.assertEqual(by_action["cellular"]["platform"]["os"], "android")
        self.assertEqual(by_action["coverage_sample"]["status"], "partial")
        self.assertIsNone(by_action["coverage_sample"]["legacy_data"]["lat"])
        self.assertIsNone(by_action["coverage_sample"]["legacy_data"]["lon"])

    def test_fixtures_are_synthetic_and_documented(self):
        self.assertIn("Synthetic", self.document["provenance"])
        # The coverage fixture must never contain an actual coordinate.
        coverage = next(
            item for item in self.fixtures
            if item["action"] == "coverage_sample"
        )
        self.assertIsNone(coverage["legacy_data"]["lat"])
        self.assertIsNone(coverage["legacy_data"]["lon"])


if __name__ == "__main__":
    unittest.main()
