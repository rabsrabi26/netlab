"""Tests for NetLab's framework-independent application services."""

import os
import tempfile
import threading
import time
import unittest
from unittest import mock

from netlab import services


class FakeStore:
    def __init__(self):
        self.saved = []
        self.history = [{"id": 1, "kind": "dns"}]
        self.run = {"id": 1, "kind": "dns"}
        self.devices = [{"ip": "192.168.1.1"}]
        self.latest_result = {"rows": []}
        self.csv_result = "host,result\nexample.com,ok\n"

    def save(self, kind, label, data):
        self.saved.append((kind, label, data))
        return len(self.saved) + 40

    def list(self):
        return self.history

    def get(self, run_id):
        return self.run if run_id == 1 else None

    def known_devices(self):
        return self.devices

    def latest(self, kind):
        return self.latest_result

    def csv(self, kind):
        return self.csv_result


class FakeReceiver:
    def __init__(self):
        self.host = "127.0.0.1"
        self.port = 5301
        self.is_running = False

    def start(self):
        self.is_running = True

    def stop(self):
        self.is_running = False

    def running(self):
        return self.is_running


class NetLabServicesTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.store = FakeStore()
        self.receiver = FakeReceiver()
        self.app = services.NetLabServices(
            self.store,
            self.temp_dir.name,
            self.receiver,
        )
        self.addCleanup(self.app.close)

    def test_action_dispatch_and_result_persistence(self):
        expected = {"resolved": True}

        with mock.patch.object(
            services.perf,
            "dns_test",
            return_value=expected,
        ) as dns_test:
            result = self.app.run_action(
                "dns",
                {"host": "example.com"},
                "DNS check",
            )

        dns_test.assert_called_once_with("example.com")
        self.assertEqual(result["resolved"], True)
        self.assertEqual(result["run_id"], 41)
        normalized = result["normalized_result"]
        self.assertEqual(normalized["action"], "dns")
        self.assertEqual(normalized["status"], "completed")
        self.assertEqual(normalized["result_id"], 41)
        self.assertEqual(normalized["target"], {"host": "example.com"})
        self.assertIn("started_at", normalized)
        self.assertIn("completed_at", normalized)
        self.assertGreaterEqual(normalized["duration_ms"], 0)
        self.assertEqual(
            normalized["legacy"]["data"],
            {"resolved": True, "run_id": 41},
        )

        self.assertEqual(len(self.store.saved), 1)
        kind, label, data = self.store.saved[0]
        self.assertEqual(kind, "dns")
        self.assertEqual(label, "DNS check")
        self.assertEqual(data, expected)

    def test_submit_task_dispatches_and_persists_result(self):
        expected = {"resolved": True}

        with mock.patch.object(
            services.perf,
            "dns_test",
            return_value=expected,
        ) as dns_test:
            task_id = self.app.submit_task(
                "dns",
                {"host": "example.com"},
                "Background DNS check",
            )

            snapshot = self._wait_for_task_state(task_id, "completed")

        dns_test.assert_called_once_with("example.com")
        self.assertEqual(snapshot["result"]["resolved"], True)
        self.assertEqual(snapshot["result"]["run_id"], 41)
        self.assertEqual(snapshot["result"]["normalized_result"]["action"], "dns")
        self.assertEqual(snapshot["result"]["normalized_result"]["legacy"]["data"]["resolved"], True)
        self.assertEqual(self.app.get_task(task_id)["state"], "completed")
        self.assertEqual(
            [task["task_id"] for task in self.app.list_tasks()],
            [task_id],
        )
        self.assertEqual(len(self.store.saved), 1)

    def test_submit_task_rejects_unknown_action(self):
        with self.assertRaisesRegex(ValueError, "Unknown action"):
            self.app.submit_task("not-a-real-action")

        self.assertEqual(self.app.list_tasks(), [])

    def test_submit_task_copies_nested_parameters(self):
        started = threading.Event()
        release = threading.Event()

        def handler(params):
            started.set()
            if not release.wait(2):
                raise RuntimeError("test handler timed out")
            return {"value": params["nested"]["value"]}

        self.app.action_registry["test_copy"] = handler
        params = {"nested": {"value": "original"}}

        try:
            task_id = self.app.submit_task("test_copy", params)
            self.assertTrue(started.wait(2))

            params["nested"]["value"] = "changed"
            release.set()

            snapshot = self._wait_for_task_state(task_id, "completed")
            self.assertEqual(snapshot["result"]["value"], "original")
        finally:
            release.set()

    def test_cancel_task_requests_running_task_cancellation(self):
        started = threading.Event()
        release = threading.Event()

        def handler(params):
            started.set()
            if not release.wait(2):
                raise RuntimeError("test handler timed out")
            return {"finished": True}

        self.app.action_registry["test_blocking"] = handler

        try:
            task_id = self.app.submit_task("test_blocking")
            self.assertTrue(started.wait(2))

            self.assertTrue(self.app.cancel_task(task_id))
            snapshot = self.app.get_task(task_id)
            self.assertEqual(snapshot["state"], "running")
            self.assertTrue(snapshot["cancellation_requested"])

            release.set()
            snapshot = self._wait_for_task_state(task_id, "cancelled")
            self.assertEqual(snapshot["state"], "cancelled")
        finally:
            release.set()

    def test_task_lookup_and_cancellation_handle_unknown_ids(self):
        self.assertIsNone(self.app.get_task("unknown"))
        self.assertFalse(self.app.cancel_task("unknown"))
        self.assertEqual(self.app.list_tasks(), [])

    def _wait_for_task_state(self, task_id, expected, timeout=3):
        deadline = time.monotonic() + timeout

        while time.monotonic() < deadline:
            snapshot = self.app.get_task(task_id)
            if snapshot is not None and snapshot["state"] == expected:
                return snapshot
            time.sleep(0.005)

        self.fail(
            f"Task {task_id} did not reach state {expected!r} "
            f"within {timeout} seconds."
        )

    def test_result_label_is_limited_to_100_characters(self):
        self.app.action_registry["test"] = lambda params: {"ok": True}

        self.app.run_action("test", {}, "x" * 150)

        self.assertEqual(len(self.store.saved[0][1]), 100)

    def test_transient_actions_are_not_saved(self):
        for kind in services.NOT_SAVED:
            with self.subTest(kind=kind):
                self.app.action_registry[kind] = (
                    lambda params: {"status": "ok"}
                )

                result = self.app.run_action(kind)

                self.assertEqual(result["status"], "ok")
                self.assertEqual(result["normalized_result"]["action"], kind)
                self.assertEqual(
                    result["normalized_result"]["legacy"]["data"],
                    {"status": "ok"},
                )

        self.assertEqual(self.store.saved, [])

    def test_normalized_target_excludes_credentials_and_unapproved_fields(self):
        self.app.action_registry["snmp"] = lambda params: {"findings": []}

        result = self.app.run_action(
            "snmp",
            {
                "host": "192.0.2.10",
                "port": 161,
                "community": "private-secret",
                "auth_password": "do-not-copy",
                "user": "operator",
            },
            "SNMP check",
        )

        self.assertEqual(
            result["normalized_result"]["target"],
            {"host": "192.0.2.10", "port": 161},
        )
        self.assertNotIn(
            "private-secret",
            str(result["normalized_result"]["target"]),
        )
        self.assertNotIn(
            "do-not-copy",
            str(result["normalized_result"]["target"]),
        )

    def test_unknown_action_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "Unknown action"):
            self.app.run_action("not-a-real-action")

        self.assertEqual(self.store.saved, [])

    def test_receiver_start_and_stop(self):
        detected = {
            "ip": "192.168.1.20",
            "subnet_note": "Detected local subnet",
        }

        with mock.patch.object(
            services.discovery,
            "local_subnet",
            return_value=detected,
        ):
            started = self.app.run_action(
                "receiver",
                {"command": "start"},
            )

            self.assertTrue(started["running"])
            self.assertEqual(started["ip"], "127.0.0.1")
            self.assertEqual(started["port"], 5301)
            self.assertTrue(self.receiver.running())

            stopped = self.app.run_action(
                "receiver",
                {"command": "stop"},
            )

            self.assertFalse(stopped["running"])
            self.assertFalse(self.receiver.running())

        self.assertEqual(self.store.saved, [])

    def test_receiver_status_preserves_configured_host(self):
        self.receiver.is_running = True

        with mock.patch.object(
            services.discovery,
            "local_subnet",
            return_value={"ip": "192.168.1.20", "subnet_note": ""},
        ):
            result = self.app.run_action("receiver")

        self.assertTrue(result["running"])
        self.assertEqual(result["ip"], "127.0.0.1")

    def test_history_and_export_methods_delegate_to_store(self):
        self.assertIs(self.app.get_history(), self.store.history)
        self.assertIs(self.app.get_run(1), self.store.run)
        self.assertIsNone(self.app.get_run(999))
        self.assertEqual(
            self.app.export_history("dns"),
            self.store.csv_result,
        )

    def test_save_rows_uses_existing_storage_format(self):
        run_id = self.app.save_rows(
            "survey",
            [{"ssid": "test-network", "dbm": -40}],
            "Wi-Fi survey",
        )

        self.assertEqual(run_id, 41)
        self.assertEqual(
            self.store.saved[0],
            (
                "survey",
                "Wi-Fi survey",
                {"rows": [{"ssid": "test-network", "dbm": -40}]},
            ),
        )

    def test_pcap_analysis_delegates_to_analyser(self):
        expected = {"packets": 3}

        with mock.patch.object(
            services.pcap,
            "analyse_bytes",
            return_value=expected,
        ) as analyser:
            result = self.app.analyse_pcap(b"pcap-data")

        analyser.assert_called_once_with(b"pcap-data")
        self.assertIs(result, expected)

    def test_capture_preserves_saved_file_result(self):
        expected = {"packets": 2}
        saved_path = os.path.join(self.temp_dir.name, "capture.pcap")

        with mock.patch.object(
            services.pcap,
            "capture",
            return_value=(expected, saved_path),
        ) as capture:
            result = self.app.action_registry["capture"](
                {"interface": "eth0", "seconds": 5}
            )

        capture.assert_called_once()
        self.assertEqual(result["saved_to"], saved_path)
        self.assertEqual(result["packets"], 2)

    def test_information_and_capabilities_delegate(self):
        info = {"ip": "192.168.1.20"}
        capability_data = {"platform": "test", "capabilities": []}

        with mock.patch.object(
            services.discovery,
            "local_subnet",
            return_value=info,
        ), mock.patch.object(
            services.pcap,
            "can_capture",
            return_value=(False, "Not available"),
        ):
            result = self.app.get_info()

        self.assertEqual(result["ip"], "192.168.1.20")
        self.assertEqual(result["capture"], False)
        self.assertEqual(result["capture_note"], "Not available")
        self.assertIn("version", result)
        self.assertIn("platform", result)

        with mock.patch.object(
            services.capabilities,
            "detect",
            return_value=capability_data,
        ):
            self.assertIs(
                self.app.get_capabilities(),
                capability_data,
            )


if __name__ == "__main__":
    unittest.main()