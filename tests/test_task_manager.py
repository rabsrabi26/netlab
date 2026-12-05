"""Tests for NetLab's bounded background task manager."""

import threading
import unittest
import math

from netlab.task_manager import (
    TaskManager,
    TaskManagerClosedError,
    TaskQueueFullError,
)


class TaskManagerTests(unittest.TestCase):
    def test_handler_result_completes_task(self):
        manager = TaskManager(lambda task: {"action": task.action})
        self.addCleanup(manager.shutdown)

        task_id = manager.start("usage")
        self.assertTrue(self._wait_for_state(manager, task_id, "completed"))

        snapshot = manager.get(task_id)
        self.assertEqual(snapshot["result"], {"action": "usage"})
        self.assertIsNotNone(snapshot["started_at"])
        self.assertIsNotNone(snapshot["completed_at"])

    def test_handler_exception_becomes_structured_failure(self):
        def handler(task):
            raise RuntimeError("measurement failed")

        manager = TaskManager(handler)
        self.addCleanup(manager.shutdown)

        task_id = manager.start("usage")
        self.assertTrue(self._wait_for_state(manager, task_id, "failed"))

        self.assertEqual(
            manager.get(task_id)["error"],
            {
                "code": "OPERATION_FAILED",
                "message": "measurement failed",
                "details": {"exception": "RuntimeError"},
            },
        )

    def test_queue_full_rejects_new_submission(self):
        started = threading.Event()
        release = threading.Event()

        def handler(task):
            started.set()
            release.wait()
            return {"ok": True}

        manager = TaskManager(handler, max_workers=1, max_queue=1)

        try:
            first_id = manager.start("first")
            self.assertTrue(started.wait(2))

            second_id = manager.start("second")

            with self.assertRaises(TaskQueueFullError):
                manager.start("third")

            self.assertEqual(manager.get(first_id)["state"], "running")
            self.assertEqual(manager.get(second_id)["state"], "queued")
        finally:
            release.set()
            self.assertTrue(manager.shutdown(2))

    def test_configured_worker_limit_is_respected(self):
        lock = threading.Lock()
        active = 0
        peak = 0
        all_started = threading.Event()
        release = threading.Event()

        def handler(task):
            nonlocal active, peak

            with lock:
                active += 1
                peak = max(peak, active)
                if active == 2:
                    all_started.set()

            release.wait()

            with lock:
                active -= 1

            return None

        manager = TaskManager(handler, max_workers=2, max_queue=4)

        try:
            task_ids = [manager.start("usage") for _ in range(4)]
            self.assertTrue(all_started.wait(2))
            self.assertEqual(peak, 2)
            self.assertEqual(
                sum(manager.get(task_id)["state"] == "running"
                    for task_id in task_ids),
                2,
            )
        finally:
            release.set()
            self.assertTrue(manager.shutdown(2))

    def test_queue_capacity_can_be_smaller_than_worker_count(self):
        manager = TaskManager(lambda task: None, max_workers=4, max_queue=1)
        self.assertTrue(manager.shutdown(2))

    def test_queued_task_can_be_cancelled(self):
        started = threading.Event()
        release = threading.Event()

        def handler(task):
            started.set()
            release.wait()
            return None

        manager = TaskManager(handler, max_workers=1, max_queue=2)

        try:
            running_id = manager.start("running")
            self.assertTrue(started.wait(2))

            queued_id = manager.start("queued")
            self.assertTrue(manager.cancel(queued_id))

            self.assertEqual(manager.get(queued_id)["state"], "cancelled")
            self.assertEqual(manager.get(running_id)["state"], "running")
        finally:
            release.set()
            self.assertTrue(manager.shutdown(2))

    def test_running_task_is_cancelled_after_handler_exits(self):
        started = threading.Event()
        release = threading.Event()

        def handler(task):
            started.set()
            release.wait()
            return {"finished": True}

        manager = TaskManager(handler)

        try:
            task_id = manager.start("usage")
            self.assertTrue(started.wait(2))

            self.assertTrue(manager.cancel(task_id))
            self.assertEqual(manager.get(task_id)["state"], "running")
            self.assertTrue(manager.get(task_id)["cancellation_requested"])

            release.set()
            self.assertTrue(self._wait_for_state(manager, task_id, "cancelled"))
        finally:
            release.set()
            self.assertTrue(manager.shutdown(2))

    def test_unknown_task_lookup_and_cancellation(self):
        manager = TaskManager(lambda task: None)
        self.addCleanup(manager.shutdown)

        self.assertIsNone(manager.get("unknown"))
        self.assertFalse(manager.cancel("unknown"))

    def test_list_tasks_returns_snapshots(self):
        manager = TaskManager(lambda task: None)
        self.addCleanup(manager.shutdown)

        task_id = manager.start("usage")
        self.assertTrue(self._wait_for_state(manager, task_id, "completed"))

        tasks = manager.list_tasks()
        self.assertEqual(len(tasks), 1)
        self.assertEqual(tasks[0]["task_id"], task_id)

    def test_shutdown_rejects_new_tasks(self):
        manager = TaskManager(lambda task: None)

        self.assertTrue(manager.shutdown(2))

        with self.assertRaises(TaskManagerClosedError):
            manager.start("usage")

    def test_shutdown_cancels_waiting_tasks(self):
        started = threading.Event()
        release = threading.Event()

        def handler(task):
            started.set()
            release.wait()
            return None

        manager = TaskManager(handler, max_workers=1, max_queue=2)

        try:
            running_id = manager.start("running")
            self.assertTrue(started.wait(2))

            queued_id = manager.start("queued")

            release.set()
            self.assertTrue(manager.shutdown(2))

            self.assertEqual(manager.get(running_id)["state"], "cancelled")
            self.assertEqual(manager.get(queued_id)["state"], "cancelled")
        finally:
            release.set()
            manager.shutdown(2)

    def test_shutdown_timeout_can_be_retried(self):
        started = threading.Event()
        release = threading.Event()

        def handler(task):
            started.set()
            release.wait()
            return None

        manager = TaskManager(handler)

        task_id = manager.start("usage")
        self.assertTrue(started.wait(2))

        self.assertFalse(manager.shutdown(0))
        self.assertEqual(manager.get(task_id)["state"], "running")

        release.set()
        self.assertTrue(manager.shutdown(2))
        self.assertEqual(manager.get(task_id)["state"], "cancelled")

    def test_invalid_constructor_arguments_are_rejected(self):
        for workers, capacity in ((0, 1), (True, 1), (1, 0), (1, False), (1, 1.5)):
            with self.subTest(workers=workers, capacity=capacity):
                with self.assertRaises(ValueError):
                    TaskManager(lambda task: None, workers, capacity)

        with self.assertRaises(TypeError):
            TaskManager(None)

    @staticmethod
    def _wait_for_state(manager, task_id, expected, timeout=2):
        """Wait briefly for a worker to publish the expected task state."""
        finished = threading.Event()

        def observe():
            import time

            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                snapshot = manager.get(task_id)
                if snapshot is not None and snapshot["state"] == expected:
                    finished.set()
                    return
                time.sleep(0.005)

        observer = threading.Thread(target=observe)
        observer.start()
        observer.join(timeout + 0.2)
        return finished.is_set()

    def test_shutdown_rejects_invalid_timeouts(self):
        manager = TaskManager(lambda task: None)
        self.addCleanup(manager.shutdown)

        invalid_timeouts = (
            True,
            False,
            -1,
            -0.1,
            float("nan"),
            float("inf"),
            float("-inf"),
            "10",
        )

        for timeout in invalid_timeouts:
            with self.subTest(timeout=timeout):
                with self.assertRaises(ValueError):
                    manager.shutdown(timeout)

        # Invalid arguments must not close the manager.
        task_id = manager.start("usage")
        self.assertTrue(self._wait_for_state(manager, task_id, "completed"))


if __name__ == "__main__":
    unittest.main()
