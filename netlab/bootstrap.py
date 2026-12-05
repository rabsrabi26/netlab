"""Application construction and resource lifecycle management."""

import os
import threading

from . import perf
from .services import NetLabServices
from .store import Store


class NetLabApplication:
    """Owns the shared services and their long-lived resources."""

    def __init__(self, store, data_dir, receiver, services):
        self.store = store
        self.data_dir = os.path.abspath(data_dir)
        self.receiver = receiver
        self.services = services
        self._closed = False
        self._close_lock = threading.Lock()

    def close(self):
        """Stop application resources safely; repeated calls are harmless."""
        with self._close_lock:
            if self._closed:
                return

            errors = []

            try:
                stopped = self.services.close()
                if stopped is False:
                    raise TimeoutError(
                        "Task manager did not stop before the timeout."
                    )
            except BaseException as error:
                errors.append(error)

            try:
                self.receiver.stop()
            except BaseException as error:
                errors.append(error)

            if errors:
                if len(errors) > 1:
                    raise errors[0] from errors[1]
                raise errors[0]

            self._closed = True


def create_application(
    db_path,
    data_dir=None,
    receiver_factory=None,
    receiver_kwargs=None,
):
    """Construct the store, receiver, and framework-independent services."""
    db_path = os.fspath(db_path)
    if not db_path:
        raise ValueError("A database path is required.")

    if data_dir is None:
        data_dir = os.path.dirname(os.path.abspath(db_path))

    data_dir = os.path.abspath(os.fspath(data_dir))
    db_parent = os.path.dirname(os.path.abspath(db_path))

    os.makedirs(data_dir, exist_ok=True)
    os.makedirs(db_parent, exist_ok=True)

    store = Store(db_path)
    factory = perf.Receiver if receiver_factory is None else receiver_factory
    receiver = factory(**(receiver_kwargs or {}))

    try:
        services = NetLabServices(store, data_dir, receiver)
    except BaseException as error:
        try:
            receiver.stop()
        except BaseException as cleanup_error:
            raise error from cleanup_error
        raise

    return NetLabApplication(store, data_dir, receiver, services)
