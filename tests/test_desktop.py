import os
import sys
import threading
import types
import unittest
from unittest import mock

from netlab import desktop


class FakeServer:
    def __init__(self):
        self.server_address = ("127.0.0.1", 43210)
        self.serve_forever = mock.Mock()
        self.shutdown = mock.Mock()
        self.server_close = mock.Mock()


class DesktopLauncherTests(unittest.TestCase):
    def setUp(self):
        self.server = FakeServer()
        self.storage = types.SimpleNamespace(
            db_path="test.db",
            data_dir="test-data",
        )
        self.webview = types.ModuleType("webview")
        self.webview.create_window = mock.Mock()
        self.webview.start = mock.Mock()

        self.modules = mock.patch.dict(
            sys.modules, {"webview": self.webview}
        )
        self.modules.start()
        self.addCleanup(self.modules.stop)

        self.server_patch = mock.patch.object(
            desktop.server, "make_server", return_value=self.server
        )
        self.make_server = self.server_patch.start()
        self.addCleanup(self.server_patch.stop)

        self.storage_patch = mock.patch.object(
            desktop, "resolve_storage_paths", return_value=self.storage
        )
        self.resolve_storage = self.storage_patch.start()
        self.addCleanup(self.storage_patch.stop)

        self.ready_patch = mock.patch.object(desktop, "_wait_until_ready")
        self.wait_ready = self.ready_patch.start()
        self.addCleanup(self.ready_patch.stop)

        self.thread_patch = mock.patch.object(desktop.threading, "Thread")
        self.thread_class = self.thread_patch.start()
        self.addCleanup(self.thread_patch.stop)

        self.thread = self.thread_class.return_value
        self.thread.is_alive.return_value = True

        def finish_thread(timeout):
            self.thread.is_alive.return_value = False

        self.thread.join.side_effect = finish_thread

    def test_launch_starts_local_server_and_opens_dashboard(self):
        desktop.launch()

        self.resolve_storage.assert_called_once_with(
            mock.ANY, db_override=None, frozen=False, portable=False
        )
        self.make_server.assert_called_once_with(
            0,
            self.storage.db_path,
            host="127.0.0.1",
            data_dir=self.storage.data_dir,
        )
        self.thread_class.assert_called_once()
        self.assertEqual(
            self.thread_class.call_args.kwargs["name"],
            "NetLab-Desktop-HTTP",
        )
        self.assertTrue(self.thread_class.call_args.kwargs["daemon"])
        self.thread.start.assert_called_once()
        self.wait_ready.assert_called_once_with(
            "http://127.0.0.1:43210/", self.thread
        )
        self.webview.create_window.assert_called_once_with(
            "NetLab",
            "http://127.0.0.1:43210/",
            min_size=(900, 650),
        )
        self.webview.start.assert_called_once()
        self.server.shutdown.assert_called_once()
        self.thread.join.assert_called_once_with(timeout=10)
        self.server.server_close.assert_called_once()

    def test_frozen_launch_without_marker_uses_installed_storage(self):
        with mock.patch.object(desktop.sys, "frozen", True, create=True):
            with mock.patch.object(desktop.sys, "platform", "win32"):
                with mock.patch.object(desktop.os.path, "isfile", return_value=False):
                    desktop.launch()

        self.resolve_storage.assert_called_once_with(
            mock.ANY, db_override=None, frozen=True, portable=False
        )

    def test_frozen_windows_launch_with_marker_uses_portable_mode(self):
        executable = r"C:\Portable\NetLab.exe"
        with mock.patch.object(desktop.sys, "frozen", True, create=True):
            with mock.patch.object(desktop.sys, "platform", "win32"):
                with mock.patch.object(desktop.sys, "executable", executable):
                    with mock.patch.object(desktop.os.path, "isfile", return_value=True):
                        desktop.launch()

        args, kwargs = self.resolve_storage.call_args
        self.assertEqual(args[0], os.path.dirname(os.path.abspath(executable)))
        self.assertIsNone(kwargs["db_override"])
        self.assertTrue(kwargs["frozen"])
        self.assertTrue(kwargs["portable"])

    def test_window_creation_failure_still_cleans_up(self):
        self.webview.create_window.side_effect = RuntimeError("window failed")

        with self.assertRaisesRegex(RuntimeError, "window failed"):
            desktop.launch()

        self.server.shutdown.assert_called_once()
        self.thread.join.assert_called_once_with(timeout=10)
        self.server.server_close.assert_called_once()

    def test_window_start_failure_still_cleans_up(self):
        self.webview.start.side_effect = RuntimeError("GUI failed")

        with self.assertRaisesRegex(RuntimeError, "GUI failed"):
            desktop.launch()

        self.server.shutdown.assert_called_once()
        self.thread.join.assert_called_once_with(timeout=10)
        self.server.server_close.assert_called_once()

    def test_readiness_failure_still_cleans_up(self):
        self.wait_ready.side_effect = RuntimeError("server not ready")

        with self.assertRaisesRegex(RuntimeError, "server not ready"):
            desktop.launch()

        self.webview.create_window.assert_not_called()
        self.webview.start.assert_not_called()
        self.server.shutdown.assert_called_once()
        self.thread.join.assert_called_once_with(timeout=10)
        self.server.server_close.assert_called_once()

    def test_server_thread_start_failure_closes_server(self):
        self.thread.start.side_effect = RuntimeError("thread failed")

        with self.assertRaisesRegex(RuntimeError, "thread failed"):
            desktop.launch()

        self.wait_ready.assert_not_called()
        self.server.shutdown.assert_not_called()
        self.thread.join.assert_not_called()
        self.server.server_close.assert_called_once()

    def test_missing_pywebview_has_install_instruction(self):
        with mock.patch.dict(sys.modules, {"webview": None}):
            with self.assertRaisesRegex(
                SystemExit, "python -m pip install pywebview"
            ):
                desktop.launch()

        self.make_server.assert_not_called()


if __name__ == "__main__":
    unittest.main()
