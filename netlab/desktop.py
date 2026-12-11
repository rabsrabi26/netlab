"""Desktop application launcher using the existing local dashboard."""

import os
import sys
import threading
import time
from urllib.error import URLError
from urllib.request import urlopen

from . import server
from .paths import resolve_storage_paths


def _wait_until_ready(url, thread, timeout=5):
    """Wait until the local dashboard accepts HTTP requests."""
    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:
        if not thread.is_alive():
            raise RuntimeError(
                "The NetLab dashboard server stopped unexpectedly."
            )

        try:
            with urlopen(url, timeout=0.5) as response:
                if response.status == 200:
                    return
        except (OSError, URLError):
            time.sleep(0.05)

    raise RuntimeError("The NetLab dashboard server did not become ready.")


def launch(db_path=None):
    """Launch the existing NetLab dashboard inside a desktop window."""
    try:
        import webview
    except ImportError as error:
        raise SystemExit(
            "Desktop mode requires pywebview. Install it with: "
            "python -m pip install pywebview"
        ) from error

    project_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    frozen = bool(getattr(sys, "frozen", False))
    executable_dir = os.path.dirname(os.path.abspath(sys.executable))
    portable_marker = os.path.join(executable_dir, "netlab.portable")
    portable = bool(
        frozen
        and sys.platform == "win32"
        and os.path.isfile(portable_marker)
    )
    storage = resolve_storage_paths(
        executable_dir if frozen else project_dir,
        db_override=db_path,
        frozen=frozen,
        portable=portable,
    )

    srv = server.make_server(
        0,
        storage.db_path,
        host="127.0.0.1",
        data_dir=storage.data_dir,
    )

    port = srv.server_address[1]
    url = f"http://127.0.0.1:{port}/"
    thread = threading.Thread(
        target=srv.serve_forever,
        name="NetLab-Desktop-HTTP",
        daemon=True,
    )
    thread_started = False

    try:
        thread.start()
        thread_started = True
        _wait_until_ready(url, thread)

        webview.create_window(
            "NetLab",
            url,
            min_size=(900, 650),
        )
        webview.start()
    finally:
        try:
            if thread_started:
                if thread.is_alive():
                    srv.shutdown()
                thread.join(timeout=10)
        finally:
            srv.server_close()

    if thread_started and thread.is_alive():
        raise RuntimeError("The NetLab dashboard server did not stop cleanly.")
