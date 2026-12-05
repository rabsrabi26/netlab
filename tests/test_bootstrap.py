"""Tests for NetLab application construction and resource lifecycle."""

import os
import tempfile
import unittest
from unittest import mock

from netlab import bootstrap


class FakeReceiver:
    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.stop_calls = 0

    def stop(self):
        self.stop_calls += 1


class BootstrapTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

    def test_create_application_initializes_store_services_and_receiver(self):
        data_dir = os.path.join(self.temp_dir.name, "data")
        db_path = os.path.join(data_dir, "netlab.db")
        receiver_factory = mock.Mock(side_effect=FakeReceiver)

        app = bootstrap.create_application(
            db_path,
            receiver_factory=receiver_factory,
            receiver_kwargs={
                "host": "127.0.0.1",
                "allowed_network": None,
            },
        )

        self.assertIsInstance(app, bootstrap.NetLabApplication)
        self.assertEqual(app.store.path, db_path)
        self.assertEqual(app.data_dir, os.path.abspath(data_dir))
        self.assertEqual(app.services.store, app.store)
        self.assertIs(app.services.receiver, app.receiver)
        self.assertEqual(
            app.services.captures_dir,
            os.path.join(os.path.abspath(data_dir), "captures"),
        )
        self.assertTrue(os.path.isfile(db_path))
        receiver = app.receiver
        receiver_factory.assert_called_once_with(
            host="127.0.0.1",
            allowed_network=None,
        )

        app.close()
        self.assertEqual(receiver.stop_calls, 1)

    def test_default_data_directory_is_database_parent(self):
        db_path = os.path.join(self.temp_dir.name, "nested", "netlab.db")
        receiver = FakeReceiver()

        app = bootstrap.create_application(
            db_path,
            receiver_factory=lambda **kwargs: receiver,
        )

        self.assertEqual(app.data_dir, os.path.dirname(os.path.abspath(db_path)))
        self.assertTrue(os.path.isfile(db_path))
        app.close()

    def test_close_is_safe_when_called_repeatedly(self):
        receiver = FakeReceiver()
        app = bootstrap.NetLabApplication(
            mock.Mock(),
            self.temp_dir.name,
            receiver,
            mock.Mock(),
        )

        app.close()
        app.close()

        self.assertEqual(receiver.stop_calls, 1)

    def test_receiver_is_stopped_if_service_initialization_fails(self):
        receiver = FakeReceiver()

        with mock.patch.object(
            bootstrap,
            "NetLabServices",
            side_effect=RuntimeError("service initialization failed"),
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                "service initialization failed",
            ):
                bootstrap.create_application(
                    os.path.join(self.temp_dir.name, "netlab.db"),
                    receiver_factory=lambda **kwargs: receiver,
                )

        self.assertEqual(receiver.stop_calls, 1)

    def test_cleanup_failure_preserves_service_initialization_error(self):
        receiver = FakeReceiver()
        receiver.stop = mock.Mock(
            side_effect=RuntimeError("receiver cleanup failed")
        )

        with mock.patch.object(
            bootstrap,
            "NetLabServices",
            side_effect=ValueError("service initialization failed"),
        ):
            with self.assertRaisesRegex(
                ValueError,
                "service initialization failed",
            ) as raised:
                bootstrap.create_application(
                    os.path.join(self.temp_dir.name, "netlab.db"),
                    receiver_factory=lambda **kwargs: receiver,
                )

        self.assertIsInstance(raised.exception.__cause__, RuntimeError)
        self.assertEqual(
            str(raised.exception.__cause__),
            "receiver cleanup failed",
        )
        receiver.stop.assert_called_once_with()

    def test_receiver_is_stopped_when_service_shutdown_times_out(self):
        receiver = FakeReceiver()
        services = mock.Mock()
        services.close.side_effect = [False, True]

        app = bootstrap.NetLabApplication(
            mock.Mock(),
            self.temp_dir.name,
            receiver,
            services,
        )

        with self.assertRaisesRegex(
            TimeoutError,
            "Task manager did not stop before the timeout",
        ):
            app.close()

        self.assertEqual(receiver.stop_calls, 1)
        self.assertFalse(app._closed)

        app.close()

        self.assertEqual(receiver.stop_calls, 2)
        self.assertTrue(app._closed)
        self.assertEqual(services.close.call_count, 2)

    def test_receiver_stop_failure_does_not_mark_application_closed(self):
        receiver = FakeReceiver()
        receiver.stop = mock.Mock(
            side_effect=[RuntimeError("stop failed"), None]
        )
        app = bootstrap.NetLabApplication(
            mock.Mock(),
            self.temp_dir.name,
            receiver,
            mock.Mock(),
        )

        with self.assertRaisesRegex(RuntimeError, "stop failed"):
            app.close()

        app.close()

        self.assertEqual(receiver.stop.call_count, 2)


if __name__ == "__main__":
    unittest.main()
