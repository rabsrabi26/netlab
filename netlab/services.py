"""Framework-independent application services for NetLab."""

import copy
import os
import time
from datetime import datetime, timezone

from .task_manager import TaskManager
from .results import normalize_result

from . import (
    __version__,
    capabilities,
    tool_availability,
    common,
    discovery,
    doctor,
    mobile,
    pcap,
    perf,
    snmp,
    wifi,
)


NOT_SAVED = {"doctor", "receiver", "coverage_sample"}


class NetLabServices:
    """Shared application operations, independent of the user interface."""

    def __init__(self, store, data_dir, receiver):
        self.store = store
        self.data_dir = os.path.abspath(data_dir)
        self.receiver = receiver
        self.captures_dir = os.path.join(self.data_dir, "captures")
        self.action_registry = self._build_actions()
        self.task_manager = TaskManager(self._handle_task)

    def _handle_task(self, task):
        """Execute a task through the existing action and persistence path."""
        return self.run_action(
            task.action,
            task.params,
            task.label,
        )

    def close(self, timeout=10):
        """Stop the background task manager."""
        return self.task_manager.shutdown(timeout)

    def submit_task(self, action, params=None, label=""):
        """Queue an application action and return its task ID."""
        if action not in self.action_registry:
            raise ValueError(f"Unknown action: {action}")

        task_params = copy.deepcopy(params if params is not None else {})
        return self.task_manager.start(action, task_params, label)

    def get_task(self, task_id):
        """Return a task snapshot, or None if the task is unknown."""
        return self.task_manager.get(task_id)

    def list_tasks(self):
        """Return snapshots of all tasks known to this service."""
        return self.task_manager.list_tasks()

    def cancel_task(self, task_id):
        """Request cancellation of a known non-terminal task."""
        return self.task_manager.cancel(task_id)

    def _capture(self, params):
        os.makedirs(self.captures_dir, exist_ok=True)

        filename = os.path.join(
            self.captures_dir,
            "capture-" + os.urandom(4).hex() + ".pcap",
        )

        result, saved_to = pcap.capture(
            params.get("interface", ""),
            params.get("seconds", 10),
            filename,
        )
        result["saved_to"] = saved_to
        return result

    def _receive(self, params):
        command = params.get("command", "status")
        info = discovery.local_subnet()

        if command == "start":
            self.receiver.start()
        elif command == "stop":
            self.receiver.stop()

        running = self.receiver.running()

        return {
            "running": running,
            "port": self.receiver.port,
            "ip": self.receiver.host if running else info.get("ip"),
            "subnet_note": info.get("subnet_note", ""),
        }

    def _build_actions(self):
        return {
            "discovery": lambda p: discovery.scan(
                p["subnet"],
                self.store.known_devices(),
                p.get("ports", True),
            ),
            "latency": lambda p: perf.latency(
                p["host"],
                p.get("count", 20),
                p.get("method", "ping"),
                p.get("port", 443),
            ),
            "dns": lambda p: perf.dns_test(p["host"]),
            "traceroute": lambda p: perf.traceroute(
                p["host"],
                p.get("max_hops", 30),
            ),
            "throughput": lambda p: perf.throughput(
                p["host"],
                p.get("port", 5301),
                p.get("seconds", 5),
            ),
            "internet": lambda p: {
                **perf.internet_speed(
                    p.get("limit_mb", 25),
                    p.get("seconds", 8),
                ),
                **(mobile.network_info() if common.IS_ANDROID else {}),
            },
            "receiver": self._receive,
            "wifi": lambda p: wifi.scan(),
            "snmp": lambda p: snmp.poll(
                p["host"],
                p.get("community", ""),
                p.get("seconds", 10),
                161,
                p.get("version", "2c"),
                p.get("user", ""),
                p.get("auth_password", ""),
                p.get("priv_password", ""),
                p.get("auth_protocol", "SHA"),
            ),
            "capture": self._capture,
            "cellular": lambda p: mobile.signal(),
            "coverage_sample": lambda p: mobile.coverage_sample(
                p.get("provider", "gps"),
            ),
            "usage": lambda p: mobile.usage(
                p.get("seconds", 10),
                self.store.latest("usage"),
            ),
            "doctor": lambda p: doctor.checks(self.data_dir),
        }

    @staticmethod
    def _utc_now():
        """Return an ISO-8601 UTC timestamp for diagnostic metadata."""
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def _diagnostic_target(params):
        """Keep only non-secret target identifiers in normalized metadata."""
        if not isinstance(params, dict):
            return None
        allowed = ("host", "subnet", "interface", "port")
        target = {
            key: params[key]
            for key in allowed
            if isinstance(params.get(key), (str, int))
            and not isinstance(params.get(key), bool)
        }
        return target or None

    def add_normalized_result(
        self, kind, legacy_result, label="", params=None,
        started_at=None, duration_ms=None,
    ):
        """Attach an additive normalized envelope without changing stored legacy data."""
        completed_at = self._utc_now()
        context = {
            "platform": {
                "os": common.PLATFORM,
                "app_version": __version__,
            },
            "target": self._diagnostic_target(params or {}),
            "label": str(label)[:100],
            "completed_at": completed_at,
        }
        if started_at is not None:
            context["started_at"] = started_at
        if duration_ms is not None:
            context["duration_ms"] = max(0, round(duration_ms))
        if isinstance(legacy_result.get("run_id"), int):
            context["result_id"] = legacy_result["run_id"]

        # The run identifier is persistence/API metadata, not part of the
        # original diagnostic payload represented by the normalized legacy view.
        legacy_data = copy.deepcopy(legacy_result)
        legacy_data.pop("run_id", None)
        legacy_result["normalized_result"] = normalize_result(
            kind, legacy_data, context
        )
        return legacy_result

    def run_action(self, kind, params=None, label=""):
        """Execute an action, persist its legacy payload, then add its normalized view."""

        if kind not in self.action_registry:
            raise ValueError("Unknown action.")

        params = params or {}
        started_at = self._utc_now()
        start_clock = time.perf_counter()
        result = self.action_registry[kind](params)

        # Preserve the original database payload exactly as existing consumers expect.
        if kind not in NOT_SAVED:
            result["run_id"] = self.save_result(kind, label, copy.deepcopy(result))

        return self.add_normalized_result(
            kind,
            result,
            label=label,
            params=params,
            started_at=started_at,
            duration_ms=(time.perf_counter() - start_clock) * 1000,
        )

    def save_result(self, kind, label, result):
        """Save a result and return its database run ID."""

        return self.store.save(kind, str(label)[:100], result)

    def get_info(self):
        """Return general application and local-network information."""

        possible, why = pcap.can_capture()

        return {
            **discovery.local_subnet(),
            "version": __version__,
            "platform": common.PLATFORM,
            "capture": possible,
            "capture_note": why,
        }

    def get_capabilities(self):
        detected = capabilities.detect()
        detected["tools"] = tool_availability.evaluate(detected)
        return detected

    def get_history(self):
        return self.store.list()

    def get_run(self, run_id):
        return self.store.get(run_id)

    def export_history(self, kind):
        return self.store.csv(kind)

    def analyse_pcap(self, content):
        return pcap.analyse_bytes(content)

    def save_rows(self, kind, rows, label=""):
        """Save survey or coverage rows using the existing storage format."""

        return self.save_result(kind, label, {"rows": rows})