"""Tests for the framework-independent task model."""

import unittest

from netlab.tasks import Task, TaskState


class TaskTests(unittest.TestCase):
    def test_new_task_starts_queued(self):
        task = Task("usage", {"seconds": 5}, "Usage check")
        snapshot = task.snapshot()

        self.assertEqual(snapshot["state"], "queued")
        self.assertEqual(snapshot["action"], "usage")
        self.assertNotIn("params", snapshot)
        self.assertEqual(snapshot["label"], "Usage check")
        self.assertIsNone(snapshot["started_at"])
        self.assertIsNone(snapshot["completed_at"])

    def test_task_has_unique_id(self):
        self.assertNotEqual(Task("usage").task_id, Task("usage").task_id)

    def test_action_is_required(self):
        for action in ("", " ", None):
            with self.subTest(action=action):
                with self.assertRaises(ValueError):
                    Task(action)

    def test_label_is_limited_to_100_characters(self):
        self.assertEqual(len(Task("usage", label="x" * 150).label), 100)

    def test_queued_task_can_start_and_complete(self):
        task = Task("usage")
        task.transition(TaskState.RUNNING)
        task.complete({"bytes": 100})

        snapshot = task.snapshot()
        self.assertEqual(snapshot["state"], "completed")
        self.assertEqual(snapshot["result"], {"bytes": 100})
        self.assertIsNotNone(snapshot["started_at"])
        self.assertIsNotNone(snapshot["completed_at"])

    def test_queued_task_can_be_cancelled_without_starting(self):
        task = Task("usage")

        self.assertTrue(task.request_cancel())
        snapshot = task.snapshot()

        self.assertEqual(snapshot["state"], "cancelled")
        self.assertTrue(snapshot["cancellation_requested"])
        self.assertIsNone(snapshot["started_at"])

    def test_running_cancellation_is_only_a_request(self):
        task = Task("usage")
        task.transition(TaskState.RUNNING)

        self.assertTrue(task.request_cancel())
        self.assertEqual(task.snapshot()["state"], "running")
        self.assertTrue(task.cancel_event.is_set())

        task.cancel()
        self.assertEqual(task.snapshot()["state"], "cancelled")

    def test_terminal_task_rejects_cancellation(self):
        task = Task("usage")
        task.transition(TaskState.RUNNING)
        task.complete()

        self.assertFalse(task.request_cancel())
        self.assertEqual(task.snapshot()["state"], "completed")

    def test_invalid_transitions_are_rejected(self):
        task = Task("usage")

        with self.assertRaises(ValueError):
            task.complete()

        task.transition(TaskState.RUNNING)
        task.fail("OPERATION_FAILED", "Test failure")

        with self.assertRaises(ValueError):
            task.transition(TaskState.RUNNING)

    def test_failure_has_structured_error(self):
        task = Task("usage")
        task.transition(TaskState.RUNNING)
        task.fail(
            "OPERATION_FAILED",
            "Measurement failed.",
            {"reason": "timeout"},
        )

        self.assertEqual(
            task.snapshot()["error"],
            {
                "code": "OPERATION_FAILED",
                "message": "Measurement failed.",
                "details": {"reason": "timeout"},
            },
        )

    def test_progress_validation(self):
        task = Task("usage")
        task.transition(TaskState.RUNNING)
        task.set_progress(50, "Halfway")

        self.assertEqual(task.snapshot()["progress"], 50)
        self.assertEqual(task.snapshot()["message"], "Halfway")

        for value in (-1, 101, True, "50"):
            with self.subTest(progress=value):
                with self.assertRaises(ValueError):
                    task.set_progress(value)

    def test_progress_requires_running_state(self):
        task = Task("usage")

        with self.assertRaises(ValueError):
            task.set_progress(25)

    def test_snapshot_does_not_expose_internal_error_dictionary(self):
        task = Task("usage")
        task.transition(TaskState.RUNNING)
        task.fail("OPERATION_FAILED", "Failure")

        snapshot = task.snapshot()
        snapshot["error"]["message"] = "Changed"

        self.assertEqual(
            task.snapshot()["error"]["message"],
            "Failure",
        )


    def test_snapshot_result_is_detached(self):
        task = Task("usage")
        task.transition(TaskState.RUNNING)
        task.complete({"rows": [{"bytes": 100}]})

        snapshot = task.snapshot()
        snapshot["result"]["rows"][0]["bytes"] = 999

        self.assertEqual(
            task.snapshot()["result"]["rows"][0]["bytes"],
            100,
        )


if __name__ == "__main__":
    unittest.main()
