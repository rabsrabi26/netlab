import platform, subprocess, os

IS_WINDOWS = platform.system() == "Windows"
IS_ANDROID = "ANDROID_ROOT" in os.environ or "com.termux" in os.environ.get("PREFIX", "")

def run(cmd, timeout=30):
    """Run a command without a shell. Returns (exit_code, output)."""
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout,
                           env={**os.environ, "LC_ALL": "C"})
        enc = "oem" if IS_WINDOWS else "utf-8"
        return p.returncode, (p.stdout + p.stderr).decode(enc, "replace")
    except FileNotFoundError:
        return 127, f"command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, f"timed out: {cmd[0]}"

def finding(level, text):
    """level: good | info | warn | bad"""
    return {"level": level, "text": text}
