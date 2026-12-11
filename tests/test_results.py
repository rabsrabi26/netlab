"""Contract tests for the unified diagnostic result model."""
import copy
import unittest

from netlab.results import normalize_finding, normalize_result, validate_result


class NormalizeFindingTests(unittest.TestCase):
    def test_legacy_levels_map_conservatively(self):
        expected = {"bad": "warning", "warn": "warning", "good": "notice", "info": "info", "future": "info"}
        for level, severity in expected.items():
            with self.subTest(level=level):
                finding = normalize_finding({"level": level, "text": "Original"}, "wifi", 1)
                self.assertEqual(finding["severity"], severity)
                self.assertEqual(finding["message"], "Original")
                self.assertEqual(finding["confidence"], "unknown")
                self.assertEqual(finding["evidence"], [])
                self.assertEqual(finding["legacy"], {"level": level, "text": "Original"})

    def test_malformed_findings_are_not_interpreted(self):
        self.assertIsNone(normalize_finding({"level": "bad"}, "wifi", 1))
        self.assertIsNone(normalize_finding("invalid", "wifi", 1))


class NormalizeResultTests(unittest.TestCase):
    def test_preserves_payload_without_mutation(self):
        legacy = {"host": "example.net", "findings": [{"level": "bad", "text": "Loss"}], "extra": {"x": [1]}}
        original = copy.deepcopy(legacy)
        result = normalize_result("latency", legacy, {"label": "test"})
        self.assertEqual(legacy, original)
        self.assertEqual(result["legacy"]["data"], original)
        self.assertEqual(result["legacy"]["kind"], "latency")
        self.assertEqual(result["legacy"]["label"], "test")

    def test_execution_and_health_status_are_separate(self):
        result = normalize_result("dns", {"findings": [{"level": "warn", "text": "Slow"}]})
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["summary"]["status"], "attention")
        self.assertEqual(result["findings"][0]["severity"], "warning")

    def test_does_not_fabricate_measurements_or_recommendations(self):
        result = normalize_result("latency", {"avg_ms": 12.5})
        self.assertEqual(result["measurements"], [])
        self.assertEqual(result["recommendations"], [])
        self.assertEqual(result["summary"]["status"], "inconclusive")

    def test_context_is_allowlisted_and_optional(self):
        result = normalize_result("wifi", {}, {
            "status": "partial",
            "platform": {"os": "linux", "app_version": "1.0-dev", "secret": "omit"},
            "target": {"interface": "wlan0"},
            "started_at": "2026-12-11T10:00:00Z",
            "duration_ms": 125,
            "summary_status": "informational",
        })
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["platform"], {"os": "linux", "app_version": "1.0-dev"})
        self.assertEqual(result["target"], {"interface": "wlan0"})
        self.assertNotIn("secret", result["platform"])
        self.assertEqual(result["summary"]["status"], "informational")
        self.assertEqual(result["duration_ms"], 125)

    def test_unknown_status_falls_back_and_unavailable_is_preserved(self):
        self.assertEqual(normalize_result("doctor", {}, {"status": "future"})["status"], "completed")
        unavailable = normalize_result("capture", {}, {"status": "unavailable"})
        self.assertEqual(unavailable["summary"]["status"], "unavailable")

    def test_malformed_and_unknown_findings_remain_in_legacy(self):
        legacy = {"findings": [{"level": "future", "text": "Unknown"}, {"level": "bad"}, "bad"]}
        result = normalize_result("doctor", legacy)
        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(result["findings"][0]["severity"], "info")
        self.assertEqual(result["legacy"]["data"], legacy)

    def test_deterministic_for_same_input(self):
        payload = {"findings": [{"level": "good", "text": "OK"}]}
        self.assertEqual(normalize_result("dns", payload), normalize_result("dns", payload))

    def test_rejects_invalid_inputs(self):
        with self.assertRaises(ValueError):
            normalize_result("", {})
        with self.assertRaises(TypeError):
            normalize_result("dns", [])


class ValidateResultTests(unittest.TestCase):
    def test_normalized_result_is_valid(self):
        self.assertTrue(validate_result(normalize_result("discovery", {"rows": []})))

    def test_invalid_status_and_missing_field_are_rejected(self):
        result = normalize_result("dns", {})
        result["status"] = "unknown"
        with self.assertRaisesRegex(ValueError, "execution status"):
            validate_result(result)
        result = normalize_result("dns", {})
        del result["measurements"]
        with self.assertRaisesRegex(ValueError, "missing required"):
            validate_result(result)

    def test_non_json_values_are_rejected(self):
        result = normalize_result("dns", {})
        result["legacy"]["data"]["bad"] = object()
        with self.assertRaisesRegex(ValueError, "non-JSON"):
            validate_result(result)


if __name__ == "__main__":
    unittest.main()
