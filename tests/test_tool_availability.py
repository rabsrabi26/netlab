"""Tests for mapping device capabilities to NetLab tools."""

import unittest

from netlab import tool_availability


def capabilities(platform="linux", **statuses):
    return {
        "platform": platform,
        "capabilities": [
            {"id": capability_id, "status": status, "reason": capability_id + " " + status}
            for capability_id, status in statuses.items()
        ],
    }


class ToolAvailabilityTests(unittest.TestCase):
    def test_static_tools_are_available_without_device_prerequisites(self):
        result = tool_availability.evaluate(capabilities())
        tools = {item["id"]: item for item in result["tools"]}

        for tool_id in ("overview", "pcap", "history", "doctor"):
            with self.subTest(tool=tool_id):
                self.assertEqual(tools[tool_id]["status"], "available")
                self.assertIn(tool_id, result["main_navigation"])

    def test_latency_uses_tcp_fallback_when_ping_is_unsupported(self):
        result = tool_availability.evaluate(capabilities(
            **{"network.ping": "unsupported", "network.tcp": "available"}
        ))
        tools = {item["id"]: item for item in result["tools"]}

        self.assertEqual(tools["latency"]["status"], "limited")
        self.assertIn("latency", result["main_navigation"])

    def test_latency_is_available_when_preferred_ping_path_works(self):
        result = tool_availability.evaluate(capabilities(
            **{"network.ping": "available", "network.tcp": "available"}
        ))
        tools = {item["id"]: item for item in result["tools"]}

        self.assertEqual(tools["latency"]["status"], "available")

    def test_heatmap_remains_available_with_manual_signal_fallback(self):
        result = tool_availability.evaluate(capabilities(
            **{"wifi.scan": "unsupported"}
        ))
        tools = {item["id"]: item for item in result["tools"]}

        self.assertEqual(tools["survey"]["status"], "limited")
        self.assertIn("survey", result["main_navigation"])

    def test_latency_is_limited_when_only_limited_fallback_exists(self):
        result = tool_availability.evaluate(capabilities(
            **{"network.ping": "unsupported", "network.tcp": "limited"}
        ))
        tools = {item["id"]: item for item in result["tools"]}

        self.assertEqual(tools["latency"]["status"], "limited")
        self.assertIn("latency", result["main_navigation"])

    def test_permission_required_capture_is_needs_setup_not_unsupported(self):
        result = tool_availability.evaluate(capabilities(
            **{"capture.live": "permission_required"}
        ))
        tools = {item["id"]: item for item in result["tools"]}

        self.assertEqual(tools["capture"]["status"], "needs_setup")
        self.assertNotIn("capture", result["main_navigation"])
        self.assertIn("capture", result["all_tools"])

    def test_android_tools_are_unsupported_on_desktop(self):
        result = tool_availability.evaluate(capabilities(platform="windows"))
        tools = {item["id"]: item for item in result["tools"]}

        self.assertEqual(tools["cellular"]["status"], "unsupported")
        self.assertEqual(tools["coverage"]["status"], "unsupported")
        self.assertNotIn("cellular", result["main_navigation"])
        self.assertIn("cellular", result["all_tools"])

    def test_android_cellular_tools_require_their_specific_capabilities(self):
        result = tool_availability.evaluate(capabilities(
            platform="android",
            **{"cellular.signal": "available", "cellular.location": "unavailable"}
        ))
        tools = {item["id"]: item for item in result["tools"]}

        self.assertEqual(tools["cellular"]["status"], "available")
        self.assertEqual(tools["coverage"]["status"], "needs_setup")

    def test_missing_route_does_not_disable_offline_packet_analysis(self):
        result = tool_availability.evaluate(capabilities(
            **{"network.route": "unavailable", "network.tcp": "available",
               "capture.offline": "available"}
        ))
        tools = {item["id"]: item for item in result["tools"]}

        self.assertEqual(tools["internet"]["status"], "needs_setup")
        self.assertEqual(tools["pcap"]["status"], "available")

    def test_unknown_capability_is_reported_as_needs_setup(self):
        result = tool_availability.evaluate(capabilities())
        tools = {item["id"]: item for item in result["tools"]}

        self.assertEqual(tools["dns"]["status"], "needs_setup")
        self.assertIn("No assessment", tools["dns"]["reason"])

    def test_all_tools_retains_every_registered_tool(self):
        result = tool_availability.evaluate(capabilities())
        expected = {definition["id"] for definition in tool_availability.TOOL_DEFINITIONS}

        self.assertEqual(set(result["all_tools"]), expected)
        self.assertEqual(len(result["tools"]), len(expected))

    def test_invalid_input_is_rejected(self):
        with self.assertRaises(TypeError):
            tool_availability.evaluate([])


if __name__ == "__main__":
    unittest.main()
