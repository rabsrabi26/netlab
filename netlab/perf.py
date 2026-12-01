import re, socket, statistics, struct, threading, time
from .common import run, finding, IS_WINDOWS

def check_host(host):
    host = host.strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,252}", host):
        raise ValueError("Invalid host name or IP address.")
    return host

def stats(samples, sent):
    ok = [s for s in samples if s is not None]
    r = {"sent": sent, "received": len(ok), "loss_pct": round(100 * (sent - len(ok)) / sent, 1)}
    if ok:
        diffs = [abs(a - b) for a, b in zip(ok[1:], ok)]
        s = sorted(ok)
        r.update(min_ms=round(s[0], 2), avg_ms=round(statistics.fmean(ok), 2),
                 median_ms=round(statistics.median(ok), 2), max_ms=round(s[-1], 2),
                 p95_ms=round(s[max(0, -(-95 * len(s) // 100) - 1)], 2),
                 stdev_ms=round(statistics.pstdev(ok), 2),
                 jitter_ms=round(statistics.fmean(diffs), 2) if diffs else 0.0)
    return r

def judge(r):
    if not r["received"]:
        return [finding("bad", "No replies. Host is down, or ICMP/the port is blocked.")]
    out = []
    loss, avg, jit = r["loss_pct"], r["avg_ms"], r["jitter_ms"]
    out.append(finding("good" if loss == 0 else "warn" if loss < 2.5 else "bad", f"Packet loss {loss}%."))
    out.append(finding("good" if avg < 50 else "warn" if avg < 150 else "bad", f"Average latency {avg} ms."))
    out.append(finding("good" if jit < 15 else "warn" if jit < 30 else "bad",
                       f"Jitter {jit} ms (mean difference between consecutive replies)."))
    if r["sent"] < 50:
        out.append(finding("info", "Small sample. Use 100+ probes for research-quality loss and p95 figures."))
    return out

def latency(host, count=20, method="ping", port=443):
    host, count = check_host(host), max(1, min(int(count), 500))
    samples = []
    for i in range(count):
        if method == "tcp":
            t = time.perf_counter()
            try:
                with socket.create_connection((host, int(port)), 2):
                    samples.append((time.perf_counter() - t) * 1000)
            except OSError:
                samples.append(None)
        else:
            cmd = ["ping", "-n", "1", "-w", "2000", host] if IS_WINDOWS else ["ping", "-c", "1", "-W", "2", host]
            code, out = run(cmd, 6)
            if code == 127:
                raise ValueError("The ping command is not installed.")
            m = re.search(r"[=<]\s*([\d.]+)\s*ms.*ttl|time[=<]\s*([\d.]+)\s*ms", out, re.I)
            samples.append(float(m.group(1) or m.group(2)) if m and code == 0 else None)
        if i < count - 1:
            time.sleep(0.2)
    r = stats(samples, count)
    return {"host": host, "method": method, "summary": r, "findings": judge(r),
            "rows": [{"probe": i + 1, "ms": None if s is None else round(s, 2)} for i, s in enumerate(samples)]}

def dns_test(name, count=5):
    name = check_host(name)
    rows = []
    for i in range(count):
        t = time.perf_counter()
        try:
            addrs = sorted({a[4][0] for a in socket.getaddrinfo(name, None)})
            rows.append({"try": i + 1, "ms": round((time.perf_counter() - t) * 1000, 2), "answer": ", ".join(addrs)})
        except OSError as e:
            rows.append({"try": i + 1, "ms": None, "answer": f"failed: {e}"})
    ok = [r["ms"] for r in rows if r["ms"] is not None]
    f = [finding("bad", "Name did not resolve.")] if not ok else [
        finding("good" if ok[0] < 100 else "warn", f"First lookup {ok[0]} ms (later ones are usually cached).")]
    return {"host": name, "rows": rows, "findings": f}

# ---- Throughput between two NetLab devices ----
CHUNK = b"\0" * 65536

def _pump(conn, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        conn.sendall(CHUNK)

def _drain(conn):
    total, t = 0, time.perf_counter()
    while data := conn.recv(65536):
        total += len(data)
    return total, time.perf_counter() - t

def _handle(conn):
    with conn:
        try:
            conn.settimeout(15)
            head = conn.recv(6, socket.MSG_WAITALL)
            magic, mode, secs = struct.unpack("!4scB", head)
            if magic != b"NLTP":
                return
            if mode == b"U":
                total, dur = _drain(conn)
                conn.sendall(struct.pack("!Qd", total, dur))
            elif mode == b"D":
                _pump(conn, min(secs, 30))
        except (OSError, struct.error):
            pass

def serve_throughput(port=5301, host="0.0.0.0", ready=None):
    with socket.create_server((host, port)) as s:
        if ready:
            ready(s.getsockname()[1])
        while True:
            conn, _ = s.accept()
            threading.Thread(target=_handle, args=(conn,), daemon=True).start()

def throughput(host, port=5301, seconds=5):
    host, seconds = check_host(host), max(1, min(int(seconds), 30))
    rows = []
    for mode, label in ((b"U", "upload"), (b"D", "download")):
        with socket.create_connection((host, int(port)), 5) as c:
            c.settimeout(seconds + 15)
            c.sendall(struct.pack("!4scB", b"NLTP", mode, seconds))
            if mode == b"U":
                _pump(c, seconds)
                c.shutdown(socket.SHUT_WR)
                total, dur = struct.unpack("!Qd", c.recv(16, socket.MSG_WAITALL))
            else:
                total, dur = _drain(c)
        rows.append({"direction": label, "MB": round(total / 1e6, 2), "seconds": round(dur, 2),
                     "Mbps": round(total * 8 / dur / 1e6, 2) if dur else 0})
    return {"host": host, "rows": rows,
            "findings": [finding("info", f"{r['direction'].title()}: {r['Mbps']} Mbps (single TCP stream).") for r in rows]}
