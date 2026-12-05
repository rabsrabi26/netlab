"""Operating-system and runtime environment detection."""

import os
import platform
from dataclasses import dataclass


@dataclass(frozen=True)
class Environment:
    """Describes the operating system and Python runtime."""

    os_name: str
    runtime: str

    @property
    def is_android(self):
        return self.os_name == "android"

    @property
    def is_windows(self):
        return self.os_name == "windows"

    @property
    def is_linux(self):
        return self.os_name == "linux"

    @property
    def is_termux(self):
        return self.runtime == "termux"


def detect_environment(environ=None, system=None):
    """Detect the OS and runtime without executing platform commands."""
    env = os.environ if environ is None else environ
    system_name = (platform.system() if system is None else system).lower()

    prefix = env.get("PREFIX", "")
    termux_runtime = "com.termux" in prefix.lower()

    if system_name == "windows":
        os_name = "windows"
    elif system_name == "linux" and (
        "ANDROID_ROOT" in env or termux_runtime
    ):
        os_name = "android"
    elif system_name == "linux":
        os_name = "linux"
    else:
        os_name = system_name or "unknown"

    runtime = (
        "termux"
        if os_name == "android" and termux_runtime
        else "python"
    )

    return Environment(os_name=os_name, runtime=runtime)
