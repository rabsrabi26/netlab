"""Checks against the real operating system. Run: python tests/smoke.py"""
import os, shutil, subprocess, sys, tempfile, threading, time, urllib.request
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from netlab import common, discovery, doctor, mobile, pcap, perf, snmp, wifi

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def step(name, fn):
    print(f"--- {name}", flush=True)
    print("   ", fn(), flush=True)

def ping():
    r = perf.latency("127.0.0.1", 3)
    assert r["summary"]["received"] == 3, r
    return r["summary"]

def devices():
    r = discovery.scan("127.0.0.0/30", scan_ports=False)
    assert any(d["ip"] == "127.0.0.1" and d["found_by"] == "ping" for d in r["rows"]), r
    return r["rows"]

def trace():
    r = perf.traceroute("127.0.0.1", 3)
    assert r["rows"][-1]["address"] == "127.0.0.1", r
    return r["rows"]

def speed():
    receiver = perf.Receiver(port=5399)
    receiver.start()
    try:
        r = perf.throughput("127.0.0.1", 5399, 1)
    finally:
        receiver.stop()
    assert all(x["Mbps"] > 0 for x in r["rows"]), r
    return r["rows"]

def counters():
    c = mobile.counters()
    assert c, "no interfaces"
    return c

def wifi_scan():
    try:
        return f"{len(wifi.raw_scan())} networks"
    except ValueError as e:  # build machines have no Wi-Fi adapter; the error must be readable
        return f"explained failure: {e}"

def setup_check():
    with tempfile.TemporaryDirectory() as d:
        return "\n    ".join(f"{r['status']:5} {r['check']}: {r['detail'][:150]}" for r in doctor.checks(d)["rows"])

def dashboard():
    with tempfile.TemporaryDirectory() as d:
        cmd = [sys.executable, os.path.join(ROOT, "run.py"), "--no-browser", "--port", "8799", "--db", os.path.join(d, "x.db")]
        first = subprocess.Popen(cmd)
        try:
            for _ in range(40):
                try:
                    page = urllib.request.urlopen("http://127.0.0.1:8799/", timeout=2).read()
                    break
                except OSError:
                    time.sleep(0.25)
            assert b"NetLab" in page
            second = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
            assert second.returncode != 0 and "already be running" in second.stderr, second
        finally:
            first.terminate()
            first.wait(10)
    return "started, served the page, and refused a second copy on the same port"

def windows_launcher():
    out = subprocess.run(["cmd", "/c", os.path.join(ROOT, "start-windows.bat"), "--version"],
                         capture_output=True, text=True, timeout=30)
    assert "NetLab" in out.stdout, out
    return out.stdout.strip()

def windows_capture():
    possible, why = pcap.can_capture()
    if not possible:
        return "skipped: " + why
    stop = threading.Event()
    def traffic():
        while not stop.is_set():
            try:
                urllib.request.urlopen("https://github.com", timeout=3).read(100)
            except OSError:
                time.sleep(0.5)
    threading.Thread(target=traffic, daemon=True).start()
    try:
        with tempfile.TemporaryDirectory() as d:
            result, path = pcap.capture("", 6, os.path.join(d, "c.pcap"))
            assert os.path.getsize(path) > 0
    finally:
        stop.set()
    assert result["summary"]["packets"] > 0
    return result["summary"], result["rows"][:6]

def snmp_checks(port):
    cases = [dict(community="public"),
             dict(version="3", user="shauser", auth_password="authpass123", priv_password="privpass123"),
             dict(version="3", user="md5user", auth_password="authpass123", auth_protocol="MD5"),
             dict(version="3", user="longuser", auth_password="authpass123", priv_password="privpass123", auth_protocol="SHA256")]
    for case in cases:
        def poll(case=case):
            r = snmp.poll("127.0.0.1", seconds=2, port=port, **case)
            assert any(i["name"] == "lo" for i in r["rows"]), r
            return r["device"]["name"], [i["name"] for i in r["rows"]]
        step(f"SNMP {case.get('user', 'v2c')}", poll)
    def wrong():
        try:
            snmp.poll("127.0.0.1", seconds=2, port=port, version="3", user="shauser",
                      auth_password="wrongpass1", priv_password="privpass123")
        except ValueError as e:
            message = str(e)
            if "authentication" not in message.lower() and "no snmp reply" not in message.lower():
                raise AssertionError(f"unexpected SNMP failure: {message}") from e
            return message
        raise AssertionError("a wrong password was accepted")
    step("SNMP wrong password", wrong)

if __name__ == "__main__":
    if "--internet" in sys.argv:
        step("Internet speed", lambda: perf.internet_speed(4, 5)["rows"])
    elif "--snmp" in sys.argv:
        snmp_checks(int(sys.argv[sys.argv.index("--snmp") + 1]))
    else:
        print("Platform:", common.PLATFORM)
        if shutil.which("ping"):
            step("Ping", ping); step("Devices", devices); step("Traceroute", trace)
        else:
            print("ping not installed: skipping ping, devices and traceroute")
        step("Device speed test", speed)
        step("DNS", lambda: perf.dns_test("localhost")["rows"][0])
        step("Traffic counters", counters)
        step("Wi-Fi", wifi_scan)
        step("Dashboard", dashboard)
        if common.IS_WINDOWS:
            step("start-windows.bat", windows_launcher)
            step("Windows capture", windows_capture)
        step("Setup check", setup_check)
    print("OK")
