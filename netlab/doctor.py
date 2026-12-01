"""Setup check: says what works on this device and how to fix what does not."""
import os, shutil, sys
from . import __version__, common, discovery, mobile, pcap, wifi
from .common import run, termux, finding

def checks(data_dir):
    out = []
    def add(name, level, detail):
        out.append({"check": name, "status": level, "detail": detail})
    def attempt(name, fn, ok="Works"):
        try:
            fn()
            add(name, "good", ok)
        except Exception as e:  # report every failure instead of stopping
            add(name, "bad", str(e)[:400])
    add("NetLab", "info", f"version {__version__}, Python {sys.version.split()[0]}, {common.PLATFORM}")
    add("Local address", "good" if discovery.route_ip() else "bad", discovery.route_ip() or "No network route found.")
    if shutil.which("ping"):
        ok = discovery.ping_once("127.0.0.1")
        add("Ping", "good" if ok else "bad", "Works" if ok else "ping ran but got no reply from this device.")
    else:
        add("Ping", "bad", "Not installed. Devices uses TCP only; choose the tcp method in Latency.")
    add("Saved data folder", "good" if os.access(data_dir, os.W_OK) else "bad", data_dir)
    if common.IS_ANDROID:
        attempt("Wi-Fi scan", wifi.raw_scan)
        attempt("Mobile cell information", mobile.cells)
        attempt("Phone network information", lambda: termux("termux-telephony-deviceinfo", timeout=15))
        attempt("Location (network source)", lambda: mobile.location("network"))
    else:
        attempt("Wi-Fi scan", wifi.raw_scan)
        add("Mobile signal and coverage", "info", "Needs an Android phone running NetLab in Termux.")
    attempt("Data usage counters", mobile.counters)
    possible, why = pcap.can_capture()
    add("Live capture", "good" if possible else "warn", why)
    if not common.IS_WINDOWS:
        add("Traceroute", "good", "traceroute installed" if shutil.which("traceroute") else "Uses ping.")
    else:
        code, _ = run(["where", "tracert"], 10)
        add("Traceroute", "good" if code == 0 else "bad", "tracert found" if code == 0 else "tracert not found")
    return {"rows": out, "findings": [finding(r["status"], f"{r['check']}: {r['detail']}") for r in out]}
