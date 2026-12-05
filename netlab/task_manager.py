"""Bounded background task execution for NetLab."""

import math
import queue
import threading
import time

from .tasks import Task, TaskState


class TaskQueueFullError(RuntimeError):
    """Raised when the waiting task queue has reached capacity."""


class TaskManagerClosedError(RuntimeError):
    """Raised when a task is submitted after shutdown begins."""


class TaskManager:
    """Execute submitted handlers using a bounded set of worker threads."""

    def __init__(self, handler, max_workers=4, max_queue=16):
        if not callable(handler):
            raise TypeError("A callable task handler is required.")
        if (
            isinstance(max_workers, bool)
            or not isinstance(max_workers, int)
            or max_workers < 1
        ):
            raise ValueError("max_workers must be a positive integer.")
        if (
            isinstance(max_queue, bool)
            or not isinstance(max_queue, int)
            or max_queue < 1
        ):
            raise ValueError("max_queue must be a positive integer.")

        self._handler = handler
        self._queue = queue.Queue(maxsize=max_queue)
        self._tasks = {}
        self._lock = threading.RLock()
        self._closed = False
        self._shutdown_started = False

        self._workers = [
            threading.Thread(
                target=self._worker,
                name=f"NetLabTaskWorker-{index + 1}",
                daemon=False,
            )
            for index in range(max_workers)
        ]

        for worker in self._workers:
            worker.start()

    def start(self, action, params=None, label=""):
        """Create and queue a task, returning its unique ID."""
        task = Task(action, params, label)

        with self._lock:
            if self._closed:
                raise TaskManagerClosedError(
                    "The task manager is shutting down."
                )

            try:
                self._queue.put_nowait(task)
            except queue.Full:
                raise TaskQueueFullError(
                    "The task queue is full. Try again later."
                ) from None

            self._tasks[task.task_id] = task

        return task.task_id

    def get(self, task_id):
        """Return a detached task snapshot, or None if not found."""
        with self._lock:
            task = self._tasks.get(task_id)

        return task.snapshot() if task is not None else None

    def list_tasks(self):
        """Return snapshots of all tasks known to this manager."""
        with self._lock:
            tasks = list(self._tasks.values())

        return [task.snapshot() for task in tasks]

    def cancel(self, task_id):
        """Request cancellation; return False if the task is unknown or terminal."""
        with self._lock:
            task = self._tasks.get(task_id)

        return task.request_cancel() if task is not None else False

    def shutdown(self, timeout=10):
        """Stop accepting work and wait up to timeout seconds for workers."""
        if timeout is not None and (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or timeout < 0
        ):
            raise ValueError("timeout must be a non-negative number or None.")

        with self._lock:
            self._closed = True

            if not self._shutdown_started:
                self._shutdown_started = True

                for task in self._tasks.values():
                    task.request_cancel()

                # Discard queued records after marking them cancelled.
                while True:
                    try:
                        self._queue.get_nowait()
                    except queue.Empty:
                        break
                    else:
                        self._queue.task_done()

        deadline = (
            None if timeout is None else time.monotonic() + timeout
        )

        for worker in self._workers:
            remaining = (
                None if deadline is None
                else max(0, deadline - time.monotonic())
            )
            worker.join(remaining)

        return not any(worker.is_alive() for worker in self._workers)

    def _worker(self):
        while True:
            try:
                item = self._queue.get(timeout=0.1)
            except queue.Empty:
                with self._lock:
                    if self._closed:
                        return
                continue

            try:
                task = item

                with task._lock:
                    if task.state != TaskState.QUEUED:
                        continue
                    task.transition(TaskState.RUNNING)

                try:
                    result = self._handler(task)
                except Exception as error:
                    if task.cancellation_requested:
                        task.cancel()
                    else:
                        task.fail(
                            "OPERATION_FAILED",
                            str(error) or type(error).__name__,
                            {"exception": type(error).__name__},
                        )
                else:
                    if task.cancellation_requested:
                        task.cancel()
                    else:
                        task.complete(result)

            finally:
                self._queue.task_done()
