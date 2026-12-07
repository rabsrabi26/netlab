import json, os, shutil, subprocess

from .environment import detect_environment

ENVIRONMENT = detect_environment()
IS_WINDOWS = ENVIRONMENT.is_windows
IS_ANDROID = ENVIRONMENT.is_android
PLATFORM = ENVIRONMENT.os_name
TERMUX_HELP = ("Install the Termux:API app from the same source as Termux (F-Droid), run 'pkg install termux-api', "
               "then allow its Location and Phone permissions in Android settings.")

def _output_encoding():
    """Return the platform-specific encoding for command output."""
    return "oem" if IS_WINDOWS else "utf-8"

def run(cmd, timeout=30):
    """Run a command without a shell. Returns (exit_code, output)."""
    try:
        kwargs = {
            "capture_output": True,
            "timeout": timeout,
            "stdin": subprocess.DEVNULL,
            "env": {**os.environ, "LC_ALL": "C"},
        }
        if IS_WINDOWS:
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        p = subprocess.run(cmd, **kwargs)
    except FileNotFoundError:
        return 127, f"command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, f"timed out: {cmd[0]}"
    except OSError as e:
        return 126, f"cannot run {cmd[0]}: {e}"
    enc = _output_encoding()
    return p.returncode, (p.stdout + p.stderr).decode(enc, "replace")

def termux(command, *args, timeout=25):
    """Call a Termux:API command and return its JSON with lower-case keys."""
    if not IS_ANDROID:
        raise ValueError("This feature works only on Android, inside Termux.")
    if not shutil.which(command):
        raise ValueError(f"{command} is not installed. {TERMUX_HELP}")
    code, out = run([command, *args], timeout)
    if code != 0 or not out.strip():
        raise ValueError(f"{command} gave no answer ({out.strip()[:150] or 'empty reply'}). {TERMUX_HELP}")
    if "not yet available on Google Play" in out or "termux-play-store" in out:
        raise ValueError("Your Termux:API is the Google Play placeholder, which does not work. Uninstall Termux, "
                         "Termux:API and any other Termux apps, then install Termux and Termux:API again from "
                         "F-Droid (f-droid.org) or github.com/termux/termux-app/releases, all from the same source. "
                         "Back up your files first, because data cannot be moved between the two versions.")
    try:
        data = json.loads(out, object_hook=lambda d: {k.lower(): v for k, v in d.items()})
    except ValueError:
        raise ValueError(f"{command} returned unreadable output: {out.strip()[:150]}")
    if isinstance(data, dict) and (data.get("api_error") or data.get("error")):
        raise ValueError(f"{data.get('api_error') or data.get('error')} {TERMUX_HELP}")
    return data

def finding(level, text):
    """level: good | info | warn | bad"""
    return {"level": level, "text": text}
