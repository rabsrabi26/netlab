"""Tests for Windows-only capability detection without requiring Windows hardware."""

import os
import shutil
import struct
import tempfile
import unittest
from unittest import mock

from netlab import capabilities, pcap, winwlan


class WindowsWlanErrorTests(unittest.TestCase):
    def test_check_preserves_windows_error_code(self):
        for code in (50, 1062):
            with self.subTest(code=code):
                with self.assertRaises(OSError) as context:
                    winwlan._check(code)

                self.assertEqual(context.exception.winerror, code)
                self.assertIn(str(code), str(context.exception))

    def test_access_denied_raises_permission_error(self):
        with self.assertRaises(PermissionError) as context:
            winwlan._check(5)

        self.assertIn("WLAN information", str(context.exception))


class WindowsWifiDetectionTests(unittest.TestCase):
    def test_adapter_present_is_limited_until_scan_time(self):
        with mock.patch.object(
            capabilities.winwlan, "interfaces", return_value=[{"state": 4}]
        ):
            status, reason, requirements = capabilities._windows_wifi_capability()

        self.assertEqual(status, "limited")
        self.assertIn("adapter is present", reason)
        self.assertTrue(requirements)

    def test_no_adapter_is_unsupported(self):
        with mock.patch.object(
            capabilities.winwlan, "interfaces", return_value=[]
        ):
            status, reason, requirements = capabilities._windows_wifi_capability()

        self.assertEqual(status, "unsupported")
        self.assertIn("no Wi-Fi adapter", reason)
        self.assertTrue(requirements)

    def test_access_denied_requires_setup(self):
        with mock.patch.object(
            capabilities.winwlan,
            "interfaces",
            side_effect=PermissionError("access denied"),
        ):
            status, reason, requirements = capabilities._windows_wifi_capability()

        self.assertEqual(status, "permission_required")
        self.assertIn("access denied", reason)
        self.assertTrue(requirements)

    def test_stopped_wlan_service_is_unavailable(self):
        error = OSError("service not active")
        error.winerror = 1062

        with mock.patch.object(
            capabilities.winwlan, "interfaces", side_effect=error
        ):
            status, reason, requirements = capabilities._windows_wifi_capability()

        self.assertEqual(status, "unavailable")
        self.assertIn("WLAN AutoConfig", reason)
        self.assertTrue(requirements)

    def test_unsupported_wlan_api_is_unsupported(self):
        error = OSError("not supported")
        error.winerror = 50

        with mock.patch.object(
            capabilities.winwlan, "interfaces", side_effect=error
        ):
            status, reason, requirements = capabilities._windows_wifi_capability()

        self.assertEqual(status, "unsupported")
        self.assertIn("not supported", reason)


class WindowsCaptureDetectionTests(unittest.TestCase):
    def test_missing_pktmon_is_unsupported(self):
        with (
            mock.patch.object(pcap, "IS_WINDOWS", True),
            mock.patch.object(pcap, "IS_ANDROID", False),
            mock.patch.object(pcap.shutil, "which", return_value=None),
        ):
            possible, reason = pcap.can_capture()

        self.assertFalse(possible)
        self.assertIn("pktmon", reason)

    def test_pktmon_without_admin_requires_elevation(self):
        with (
            mock.patch.object(pcap, "IS_WINDOWS", True),
            mock.patch.object(pcap, "IS_ANDROID", False),
            mock.patch.object(pcap.shutil, "which", return_value="C:/Windows/System32/pktmon.exe"),
            mock.patch.object(pcap, "_is_windows_admin", return_value=False),
        ):
            possible, reason = pcap.can_capture()

        self.assertFalse(possible)
        self.assertIn("administrator", reason.lower())

    def test_pktmon_with_admin_is_available(self):
        with (
            mock.patch.object(pcap, "IS_WINDOWS", True),
            mock.patch.object(pcap, "IS_ANDROID", False),
            mock.patch.object(pcap.shutil, "which", return_value="C:/Windows/System32/pktmon.exe"),
            mock.patch.object(pcap, "_is_windows_admin", return_value=True),
        ):
            possible, reason = pcap.can_capture()

        self.assertTrue(possible)
        self.assertIn("pktmon", reason)


class WindowsCaptureExecutionTests(unittest.TestCase):
    @staticmethod
    def fake_pktmon_run(args, timeout):
        if len(args) > 1 and args[1] == "etl2pcap":
            output = args[args.index("--out") + 1]
            with open(output, "wb") as stream:
                frame = b"\x00" * 12 + b"\x88\xcc" + b"\x00"
                stream.write(
                    struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1)
                )
                stream.write(
                    struct.pack("<IIII", 1, 0, len(frame), len(frame))
                )
                stream.write(frame)
        return 0, ""

    def test_capture_without_save_path_uses_temporary_file(self):
        with (
            mock.patch.object(pcap, "run", side_effect=self.fake_pktmon_run),
            mock.patch.object(pcap.time, "sleep"),
        ):
            result, saved_to = pcap.capture_windows(1)

        try:
            self.assertTrue(saved_to.endswith(".pcapng"))
            self.assertTrue(os.path.isfile(saved_to))
            self.assertTrue(
                os.path.basename(os.path.dirname(saved_to)).startswith(
                    "netlab-capture-"
                )
            )
        finally:
            shutil.rmtree(os.path.dirname(saved_to), ignore_errors=True)

    def test_failed_start_removes_temporary_directory(self):
        with tempfile.TemporaryDirectory() as parent:
            capture_dir = os.path.join(parent, "netlab-capture-test")
            os.mkdir(capture_dir)

            with (
                mock.patch.object(pcap.tempfile, "mkdtemp", return_value=capture_dir),
                mock.patch.object(pcap, "run", return_value=(1, "capture busy")),
            ):
                with self.assertRaises(ValueError):
                    pcap.capture_windows(1)

            self.assertFalse(os.path.exists(capture_dir))

    def test_failed_conversion_removes_temporary_directory(self):
        with tempfile.TemporaryDirectory() as parent:
            capture_dir = os.path.join(parent, "netlab-capture-test")
            os.mkdir(capture_dir)

            def failed_conversion(args, timeout):
                if len(args) > 1 and args[1] == "etl2pcap":
                    return 1, "conversion failed"
                return 0, ""

            with (
                mock.patch.object(pcap.tempfile, "mkdtemp", return_value=capture_dir),
                mock.patch.object(pcap, "run", side_effect=failed_conversion),
                mock.patch.object(pcap.time, "sleep"),
            ):
                with self.assertRaises(ValueError):
                    pcap.capture_windows(1)

            self.assertFalse(os.path.exists(capture_dir))

    def test_capture_with_save_path_preserves_requested_location(self):
        with tempfile.TemporaryDirectory() as directory:
            requested = os.path.join(directory, "explicit.pcap")

            with (
                mock.patch.object(pcap, "run", side_effect=self.fake_pktmon_run),
                mock.patch.object(pcap.time, "sleep"),
            ):
                result, saved_to = pcap.capture_windows(1, requested)

            self.assertEqual(
                saved_to, os.path.join(directory, "explicit.pcapng")
            )
            self.assertTrue(os.path.isfile(saved_to))


if __name__ == "__main__":
    unittest.main()
