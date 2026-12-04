import ipaddress, re, shutil, socket, ssl, statistics, struct, threading, time
import urllib.error, urllib.request
from .common import run, finding, IS_WINDOWS

def check_host(host):
    host = str(host).strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,252}", host):
        raise ValueError("Enter a host name or IP address, without http:// or spaces.")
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
        return [finding("bad", "No replies. The host is down, or ping/the port is blocked. Try the other method.")]
    out = []
    loss, avg, jit = r["loss_pct"], r["avg_ms"], r["jitter_ms"]
    out.append(finding("good" if loss == 0 else "warn" if loss < 2.5 else "bad", f"Packet loss {loss}%."))
    out.append(finding("good" if avg < 50 else "warn" if avg < 150 else "bad", f"Average latency {avg} ms."))
    out.append(finding("good" if jit < 15 else "warn" if jit < 30 else "bad",
                       f"Jitter {jit} ms (mean difference between consecutive replies)."))
    if r["sent"] < 50:
        out.append(finding("info", "Small sample. Use 100+ probes for research-quality loss and p95 figures."))
    return out

def ping_time(out):
    """Round-trip time from one ping reply (Windows, Linux or Android), or None."""
    m = (re.search(r"[=<]\s*([\d.,]+)\s*(?:ms|мс)\s+TTL", out, re.I)        # Windows, any language
         or re.search(r"time[=<]\s*([\d.,]+)\s*ms", out, re.I))               # Linux, Android, IPv6
    return float(m.group(1).replace(",", ".")) if m else None

def latency(host, count=20, method="ping", port=443):
    host, count = check_host(host), max(1, min(int(count), 500))
    if method == "ping" and not shutil.which("ping"):
        raise ValueError("The ping command is not installed. Choose the tcp method.")
    if method == "tcp":
        try:
            target = socket.getaddrinfo(host, int(port), type=socket.SOCK_STREAM)[0][4][0]
        except OSError:
            raise ValueError(f"Cannot resolve {host}.")
    samples, last = [], ""
    for i in range(count):
        if method == "tcp":
            t = time.perf_counter()
            try:
                with socket.create_connection((target, int(port)), 2):
                    samples.append((time.perf_counter() - t) * 1000)
            except OSError as e:
                samples.append(None); last = str(e)
        else:
            cmd = ["ping", "-n", "1", "-w", "2000", host] if IS_WINDOWS else ["ping", "-c", "1", "-W", "2", host]
            code, last = run(cmd, 8)
            samples.append(ping_time(last) if code == 0 else None)
        if i < count - 1:
            time.sleep(0.2)
    r = stats(samples, count)
    findings = judge(r)
    if not r["received"] and last.strip():
        findings.append(finding("info", "Last message: " + " ".join(last.split())[:200]))
    return {"host": host, "method": method, "summary": r, "findings": findings,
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

# ---- Traceroute ----
IP_RE = r"(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F]*:[0-9a-fA-F:]+(?:%\w+)?)"

def parse_trace(text):
    """Parses 'tracert -d' (any language) and 'traceroute -n' output."""
    rows = []
    for line in text.splitlines():
        m = re.match(r"\s*(\d{1,2})\s+(.*)", line)
        if not m:
            continue
        rest = m.group(2)
        times = [float(t.replace(",", ".")) for t in re.findall(r"<?\s*(\d+(?:[.,]\d+)?)\s*(?:ms|мс)", rest)]
        ips = re.findall(r"(?<![\w.:])(" + IP_RE + r")(?![\w.])", rest)
        if not times and "*" not in rest:
            continue
        rows.append({"hop": int(m.group(1)), "address": ips[-1] if ips else "*",
                     "ms": round(statistics.fmean(times), 2) if times else None,
                     "replies": len(times)})
    return rows

def _trace_with_ping(ip, max_hops):
    """Fallback for systems without traceroute (Android): ping with a growing TTL."""
    rows, silent = [], 0
    for ttl in range(1, max_hops + 1):
        start = time.perf_counter()
        _, out = run(["ping", "-n", "-c", "1", "-W", "1", "-t", str(ttl), ip], 5)
        wall = (time.perf_counter() - start) * 1000
        exceeded = re.search(r"^From\s+(?:\S+\s+\()?(\d{1,3}(?:\.\d{1,3}){3})", out, re.M)
        reached = re.search(r"bytes from .*ttl=", out, re.I)
        if reached:
            rows.append({"hop": ttl, "address": ip, "ms": ping_time(out), "replies": 1})
            break
        silent = 0 if exceeded else silent + 1
        rows.append({"hop": ttl, "address": exceeded.group(1) if exceeded else "*",
                     "ms": round(wall, 1) if exceeded else None, "replies": 1 if exceeded else 0})
        if silent >= 6:
            break
    return rows

def traceroute(host, max_hops=30):
    host, max_hops = check_host(host), max(1, min(int(max_hops), 30))
    try:
        ip = socket.getaddrinfo(host, None, socket.AF_INET)[0][4][0]
    except OSError:
        raise ValueError(f"Cannot resolve {host} to an IPv4 address.")
    note = None
    if IS_WINDOWS:
        code, out = run(["tracert", "-d", "-h", str(max_hops), "-w", "1000", ip], 180)
        rows = parse_trace(out)
    elif shutil.which("traceroute"):
        code, out = run(["traceroute", "-n", "-q", "3", "-w", "1", "-m", str(max_hops), ip], 180)
        rows = parse_trace(out)
    elif shutil.which("ping"):
        rows, out = _trace_with_ping(ip, max_hops), ""
        note = "Hop times were measured around the ping command, so they include a few ms of overhead."
    else:
        raise ValueError("Neither traceroute nor ping is available.")
    if not rows:
        raise ValueError("Traceroute gave no hops: " + " ".join(out.split())[:200])
    reached = rows[-1]["address"] == ip
    f = [finding("good", f"Reached {host} in {rows[-1]['hop']} hop(s).") if reached else
         finding("warn", "The destination did not answer. A firewall may be dropping the probes.")]
    if any(r["address"] == "*" for r in rows):
        f.append(finding("info", "Silent hops (*) are common: many routers do not reply to probes."))
    if note:
        f.append(finding("info", note))
    return {"host": host, "address": ip, "rows": rows, "findings": f}

# ---- Throughput between two NetLab devices ----
CHUNK = b"\0" * 65536
MAX_RECEIVER_CLIENTS = 2
MAX_TRANSFER_BYTES = 64 * 1024 * 1024 * 1024


def _recv_exact(conn, n):
    # socket.MSG_WAITALL fails on Windows when a timeout is set, so read in a loop.
    data = b""
    while len(data) < n:
        part = conn.recv(n - len(data))
        if not part:
            raise OSError("Connection closed early.")
        data += part
    return data


def _pump(conn, seconds, max_bytes=None):
    end = time.monotonic() + seconds
    sent = 0
    while time.monotonic() < end and (max_bytes is None or sent < max_bytes):
        chunk = CHUNK
        if max_bytes is not None:
            chunk = chunk[:min(len(chunk), max_bytes - sent)]
        conn.sendall(chunk)
        sent += len(chunk)
    return sent


def _drain(conn, max_bytes=MAX_TRANSFER_BYTES, max_seconds=45):
    total, t = 0, time.perf_counter()
    deadline = time.monotonic() + max_seconds
    while total < max_bytes:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise socket.timeout("Transfer exceeded the maximum duration.")
        conn.settimeout(min(15, remaining))
        data = conn.recv(min(65536, max_bytes - total))
        if not data:
            break
        total += len(data)
    return total, time.perf_counter() - t


def _handle(conn, max_transfer_bytes=MAX_TRANSFER_BYTES):
    with conn:
        try:
            conn.settimeout(15)
            magic, mode, secs = struct.unpack("!4scB", _recv_exact(conn, 6))
            if magic != b"NLTP":
                return
            if mode == b"U":
                total, dur = _drain(conn, max_transfer_bytes)
                conn.sendall(struct.pack("!Qd", total, dur))
            elif mode == b"D":
                _pump(conn, min(secs, 30))
        except (OSError, struct.error):
            pass


def serve_throughput(port=5301, host="0.0.0.0", ready=None, stop=None,
                     max_clients=MAX_RECEIVER_CLIENTS,
                     max_transfer_bytes=MAX_TRANSFER_BYTES,
                     allowed_network=None):
    stop = stop or threading.Event()
    network = (
        ipaddress.ip_network(allowed_network, strict=False)
        if allowed_network else None
    )
    slots = threading.BoundedSemaphore(max(1, int(max_clients)))
    active = set()
    active_lock = threading.Lock()

    with socket.create_server((host, port)) as s:
        s.settimeout(0.5)
        if ready:
            ready(s.getsockname()[1])

        def worker(conn):
            try:
                _handle(conn, max_transfer_bytes)
            finally:
                with active_lock:
                    active.discard(conn)
                slots.release()

        try:
            while not stop.is_set():
                try:
                    conn, address = s.accept()
                except socket.timeout:
                    continue

                if network:
                    try:
                        client_ip = ipaddress.ip_address(address[0])
                    except ValueError:
                        conn.close()
                        continue

                    if client_ip.version != network.version or client_ip not in network:
                        conn.close()
                        continue

                if stop.is_set() or not slots.acquire(blocking=False):
                    conn.close()
                    continue

                with active_lock:
                    active.add(conn)

                try:
                    threading.Thread(
                        target=worker,
                        args=(conn,),
                        daemon=True
                    ).start()
                except RuntimeError:
                    with active_lock:
                        active.discard(conn)
                    conn.close()
                    slots.release()
        finally:
            # Closing active sockets interrupts workers blocked in recv/send.
            with active_lock:
                connections = list(active)
            for conn in connections:
                try:
                    conn.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    conn.close()
                except OSError:
                    pass


class Receiver:
    """Dashboard receiver with synchronized startup and shutdown."""

    def __init__(
        self, port=5301, lifetime=600, host="0.0.0.0",
        allowed_network=None
    ):
        self.requested_port = port
        self.port = port
        self.lifetime = lifetime
        self.default_host = host
        self.allowed_network = (
            ipaddress.ip_network(allowed_network, strict=False)
            if allowed_network else None
        )
        self.host = host
        self.stop_event, self.thread, self.timer = None, None, None
        self._state_lock = threading.Lock()

    def running(self):
        with self._state_lock:
            return bool(self.thread and self.thread.is_alive())

    def start(self, host=None):
        with self._state_lock:
            if self.thread and self.thread.is_alive():
                if self.stop_event and self.stop_event.is_set():
                    raise RuntimeError(
                        "The throughput receiver is still shutting down."
                    )
                return

            if self.timer:
                self.timer.cancel()
                self.timer = None

            self.thread = None
            self.stop_event = None

            self.host = host or self.default_host
            self.port = self.requested_port
            self.stop_event = threading.Event()
            ready, error = threading.Event(), []

            def serve():
                try:
                    serve_throughput(
                        self.port,
                        host=self.host,
                        ready=lambda p: (
                            setattr(self, "port", p),
                            ready.set()
                        ),
                        stop=self.stop_event,
                        allowed_network=self.allowed_network
                    )
                except OSError as exc:
                    error.append(exc)
                    ready.set()

            self.thread = threading.Thread(target=serve, daemon=True)
            self.thread.start()

            if not ready.wait(5):
                self.stop_event.set()
                self.thread.join(3)

                if self.thread.is_alive():
                    raise RuntimeError(
                        "Receiver startup timed out and its thread "
                        "did not terminate."
                    )

                self.thread = None
                self.stop_event = None
                raise ValueError(
                    "Timed out while starting the throughput receiver."
                )

            if error:
                self.thread.join(3)

                if self.thread.is_alive():
                    raise RuntimeError(
                        "Receiver startup failed and its thread "
                        "did not terminate."
                    )

                message = str(error[0])
                self.thread = None
                self.stop_event = None
                raise ValueError(
                    f"Cannot listen on TCP {self.port}: {message}"
                )

            self.timer = threading.Timer(self.lifetime, self.stop)
            self.timer.daemon = True
            self.timer.start()

    def stop(self):
        with self._state_lock:
            if self.timer:
                self.timer.cancel()
                self.timer = None

            if self.stop_event:
                self.stop_event.set()

            thread = self.thread

            if thread and thread is threading.current_thread():
                raise RuntimeError(
                    "The receiver cannot join its own server thread."
                )

            if thread and thread.is_alive():
                thread.join(3)

                if thread.is_alive():
                    raise RuntimeError(
                        "The throughput receiver did not stop "
                        "within 3 seconds."
                    )

            self.thread = None
            self.stop_event = None

def throughput(host, port=5301, seconds=5):
    host, seconds = check_host(host), max(1, min(int(seconds), 30))
    rows = []
    for mode, label in ((b"U", "upload"), (b"D", "download")):
        try:
            with socket.create_connection((host, int(port)), 5) as c:
                c.settimeout(seconds + 15)
                c.sendall(struct.pack("!4scB", b"NLTP", mode, seconds))
                if mode == b"U":
                    _pump(c, seconds, MAX_TRANSFER_BYTES)
                    c.shutdown(socket.SHUT_WR)
                    total, dur = struct.unpack("!Qd", _recv_exact(c, 16))
                else:
                    total, dur = _drain(c, MAX_TRANSFER_BYTES)
        except OSError as e:
            raise ValueError(f"No NetLab speed test receiver answered at {host}:{port} ({e}). On that device, open "
                             "Speed and choose 'Start receiver', and allow it through the firewall.")
        rows.append({"direction": label, "MB": round(total / 1e6, 2), "seconds": round(dur, 2),
                     "Mbps": round(total * 8 / dur / 1e6, 2) if dur else 0})
    return {"host": host, "rows": rows,
            "findings": [finding("info", f"{r['direction'].title()}: {r['Mbps']} Mbps (single TCP stream).") for r in rows]}

# ---- Internet speed test (works over mobile data) ----
SPEED_URL = "https://speed.cloudflare.com"

def internet_speed(limit_mb=25, seconds=8, base=None):
    base = base or SPEED_URL
    limit, seconds = max(2, min(int(limit_mb), 500)) * 1_000_000, max(3, min(int(seconds), 30))
    head = {"User-Agent": "NetLab", "Referer": base + "/"}

    def fetch(path, data=None):
        return urllib.request.urlopen(urllib.request.Request(base + path, data, head), timeout=15)

    try:
        pings = []
        for _ in range(8):
            t = time.perf_counter()
            with fetch("/__down?bytes=0") as r:
                r.read()
            pings.append((time.perf_counter() - t) * 1000)
        rows = []
        # Download: half of the data limit, stop at the time or data limit.
        total, budget, start = 0, limit // 2, time.perf_counter()
        while total < budget and time.perf_counter() - start < seconds:
            with fetch(f"/__down?bytes={min(budget - total, 5_000_000)}") as r:
                while part := r.read(65536):
                    total += len(part)
                    if time.perf_counter() - start >= seconds:
                        break
        rows.append(("download", total, time.perf_counter() - start))
        total, start = 0, time.perf_counter()
        block = b"0" * 250_000
        while total < limit - budget and time.perf_counter() - start < seconds:
            with fetch("/__up", block) as r:
                r.read()
            total += len(block)
        rows.append(("upload", total, time.perf_counter() - start))
    except (urllib.error.URLError, OSError, ssl.SSLError) as e:
        raise ValueError(f"Internet speed test could not reach {base}: {getattr(e, 'reason', e)}")
    rows = [{"direction": d, "MB": round(n / 1e6, 2), "seconds": round(t, 2),
             "Mbps": round(n * 8 / t / 1e6, 2) if t else 0} for d, n, t in rows]
    delay = round(statistics.median(pings[1:]), 1)
    return {"host": base, "rows": rows, "request_ms": delay, "findings":
            [finding("info", f"{r['direction'].title()}: {r['Mbps']} Mbps.") for r in rows] +
            [finding("info", f"Median small-request time {delay} ms (includes connection and TLS setup)."),
             finding("info", f"Used about {round(sum(r['MB'] for r in rows), 1)} MB of data. Single connection, "
                             "so fast links may read lower than multi-stream tests.")]}
