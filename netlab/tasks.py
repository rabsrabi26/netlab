"""Framework-independent task state and lifecycle model."""

import copy
import threading
import uuid
from datetime import datetime, timezone
from enum import Enum


class TaskState(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


TERMINAL_STATES = {
    TaskState.COMPLETED,
    TaskState.FAILED,
    TaskState.CANCELLED,
}

ALLOWED_TRANSITIONS = {
    TaskState.QUEUED: {TaskState.RUNNING, TaskState.CANCELLED},
    TaskState.RUNNING: {
        TaskState.COMPLETED,
        TaskState.FAILED,
        TaskState.CANCELLED,
    },
    TaskState.COMPLETED: set(),
    TaskState.FAILED: set(),
    TaskState.CANCELLED: set(),
}


def utc_now():
    """Return an ISO-8601 UTC timestamp."""
    return datetime.now(timezone.utc).isoformat()


class Task:
    """Thread-safe record for one application operation."""

    def __init__(self, action, params=None, label=""):
        if not isinstance(action, str) or not action.strip():
            raise ValueError("A task action is required.")

        self.task_id = uuid.uuid4().hex
        self.action = action
        self.params = dict(params or {})
        self.label = str(label)[:100]

        self.state = TaskState.QUEUED
        self.created_at = utc_now()
        self.started_at = None
        self.completed_at = None

        self.progress = None
        self.message = ""
        self.result = None
        self.error = None

        self._lock = threading.RLock()
        self._cancel_event = threading.Event()

    @property
    def cancellation_requested(self):
        return self._cancel_event.is_set()

    @property
    def cancel_event(self):
        """Expose the event for cooperative cancellation checkpoints."""
        return self._cancel_event

    def transition(self, new_state):
        """Move to a permitted state, recording lifecycle timestamps."""
        if not isinstance(new_state, TaskState):
            new_state = TaskState(new_state)

        with self._lock:
            if new_state not in ALLOWED_TRANSITIONS[self.state]:
                raise ValueError(
                    f"Invalid task transition: {self.state.value} "
                    f"to {new_state.value}."
                )

            self.state = new_state

            if new_state == TaskState.RUNNING:
                self.started_at = utc_now()

            if new_state in TERMINAL_STATES:
                self.completed_at = utc_now()

            return self.state

    def request_cancel(self):
        """Request cancellation without falsely terminating running work."""
        with self._lock:
            if self.state in TERMINAL_STATES:
                return False

            self._cancel_event.set()

            if self.state == TaskState.QUEUED:
                self.transition(TaskState.CANCELLED)

            return True

    def set_progress(self, progress, message=None):
        """Set optional progress between 0 and 100."""
        if progress is not None:
            if isinstance(progress, bool) or not isinstance(progress, (int, float)):
                raise ValueError("Task progress must be a number or None.")
            if not 0 <= progress <= 100:
                raise ValueError("Task progress must be between 0 and 100.")

        with self._lock:
            if self.state != TaskState.RUNNING:
                raise ValueError("Progress can only be updated while running.")

            self.progress = progress
            if message is not None:
                self.message = str(message)

    def complete(self, result=None):
        with self._lock:
            self.transition(TaskState.COMPLETED)
            self.result = result

    def fail(self, code, message, details=None):
        if not isinstance(code, str) or not code.strip():
            raise ValueError("An error code is required.")
        if not isinstance(message, str) or not message.strip():
            raise ValueError("An error message is required.")

        with self._lock:
            self.transition(TaskState.FAILED)
            self.error = {
                "code": code,
                "message": message,
                "details": details,
            }

    def cancel(self):
        """Mark a running task cancelled after its operation has stopped."""
        with self._lock:
            if self.state != TaskState.RUNNING:
                raise ValueError("Only a running task can be marked cancelled.")

            self._cancel_event.set()
            self.transition(TaskState.CANCELLED)

    def snapshot(self):
        """Return a detached, serialization-friendly task representation."""
        with self._lock:
            return {
                "task_id": self.task_id,
                "action": self.action,
                "label": self.label,
                "state": self.state.value,
                "created_at": self.created_at,
                "started_at": self.started_at,
                "completed_at": self.completed_at,
                "progress": self.progress,
                "message": self.message,
                "cancellation_requested": self._cancel_event.is_set(),
                "result": copy.deepcopy(self.result),
                "error": copy.deepcopy(self.error),
            }
