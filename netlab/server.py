import ipaddress, json, os, sys, threading, traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
from . import __version__, common, discovery, perf, wifi, snmp, pcap, mobile, doctor, capabilities
from .store import Store

WEB = os.path.join(os.path.dirname(__file__), "web")
# Only these files are served; request paths are never turned into file paths.
STATIC = {"/": ("index.html", "text/html"), "/style.css": ("style.css", "text/css"),
          "/app.js": ("app.js", "text/javascript"), "/logo.svg": ("logo.svg", "image/svg+xml"),
          "/manifest.json": ("manifest.json", "application/manifest+json")}
NOT_SAVED = {"doctor", "receiver", "coverage_sample"}
CSP = "default-src 'self'; img-src 'self' blob: data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'"
MAX_UPLOAD = 100 * 1024 * 1024
HTTP_REQUEST_TIMEOUT = 15
MAX_HTTP_WORKERS = 16

def actions(store, data_dir, receiver):
    captures = os.path.join(data_dir, "captures")
    def live(p):
        os.makedirs(captures, exist_ok=True)
        name = os.path.join(captures, f"capture-{os.urandom(4).hex()}.pcap")
        r, r["saved_to"] = pcap.capture(p.get("interface", ""), p.get("seconds", 10), name)
        return r
    def receive(p):
        command = p.get("command", "status")
        info = discovery.local_subnet()

        if command == "start":
            receiver.start()
        elif command == "stop":
            receiver.stop()

        running = receiver.running()
        return {
            "running": running,
            "port": receiver.port,
            "ip": receiver.host if running else info.get("ip"),
            "subnet_note": info.get("subnet_note", "")
        }
    return {
        "discovery": lambda p: discovery.scan(p["subnet"], store.known_devices(), p.get("ports", True)),
        "latency": lambda p: perf.latency(p["host"], p.get("count", 20), p.get("method", "ping"), p.get("port", 443)),
        "dns": lambda p: perf.dns_test(p["host"]),
        "traceroute": lambda p: perf.traceroute(p["host"], p.get("max_hops", 30)),
        "throughput": lambda p: perf.throughput(p["host"], p.get("port", 5301), p.get("seconds", 5)),
        "internet": lambda p: {**perf.internet_speed(p.get("limit_mb", 25), p.get("seconds", 8)),
                               **(mobile.network_info() if common.IS_ANDROID else {})},
        "receiver": receive,
        "wifi": lambda p: wifi.scan(),
        "snmp": lambda p: snmp.poll(p["host"], p.get("community", ""), p.get("seconds", 10), 161, p.get("version", "2c"),
                                    p.get("user", ""), p.get("auth_password", ""), p.get("priv_password", ""),
                                    p.get("auth_protocol", "SHA")),
        "capture": live,
        "cellular": lambda p: mobile.signal(),
        "coverage_sample": lambda p: mobile.coverage_sample(p.get("provider", "gps")),
        "usage": lambda p: mobile.usage(p.get("seconds", 10), store.latest("usage")),
        "doctor": lambda p: doctor.checks(data_dir),
    }

def make_server(port, db_path, host="127.0.0.1", allowed_network=None):
    network = ipaddress.ip_network(allowed_network, strict=False) if allowed_network else None
    if network:
        address = ipaddress.ip_address(host)
        if network.version != 4 or address not in network or not network.is_private:
            raise ValueError("LAN mode requires a private IPv4 bind address inside the allowed subnet.")
    store = Store(db_path)
    receiver = perf.Receiver(
        host=host,
        allowed_network=network,
    )
    acts = actions(store, os.path.dirname(os.path.abspath(db_path)), receiver)

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(HTTP_REQUEST_TIMEOUT)
            super().setup()

        def log_message(self, *a): pass

        def send(self, code, body, ctype="application/json", extra=()):
            if not isinstance(body, bytes):
                body = (body if isinstance(body, str) else json.dumps(body)).encode()
            self.send_response(code)
            for k, v in (("Content-Type", ctype), ("Content-Length", str(len(body))),
                         ("X-Content-Type-Options", "nosniff"), ("Cache-Control", "no-store"), *extra):
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def local(self):
            # Exact Host validation prevents DNS-rebinding; LAN mode also limits client IPs.
            p = self.server.server_address[1]
            if network is None:
                allowed = self.headers.get("Host") in (f"127.0.0.1:{p}", f"localhost:{p}")
            else:
                allowed = self.headers.get("Host") == f"{host}:{p}"
                try:
                    client_ip = ipaddress.ip_address(self.client_address[0])
                    allowed = allowed and client_ip.version == 4 and client_ip in network
                except ValueError:
                    allowed = False
            if allowed:
                return True
            self.send(403, {"error": "Forbidden host or client network."})
            return False

        def do_GET(self):
            if not self.local(): return
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            if u.path in STATIC:
                name, ctype = STATIC[u.path]
                with open(os.path.join(WEB, name), "rb") as f:
                    self.send(200, f.read(), ctype + "; charset=utf-8", [("Content-Security-Policy", CSP)])
            elif u.path == "/api/info":
                possible, why = pcap.can_capture()
                self.send(200, {**discovery.local_subnet(), "version": __version__, "platform": common.PLATFORM,
                                "capture": possible, "capture_note": why})
            elif u.path == "/api/capabilities":
                self.send(200, capabilities.detect())
            elif u.path == "/api/history":
                self.send(200, store.list())
            elif u.path == "/api/run" and q.get("id", "").isdigit():
                r = store.get(int(q["id"]))
                self.send(200 if r else 404, r or {"error": "Not found."})
            elif u.path == "/api/export" and q.get("kind", "").isalpha():
                self.send(200, store.csv(q["kind"]), "text/csv; charset=utf-8",
                          [("Content-Disposition", f'attachment; filename="netlab-{q["kind"]}.csv"')])
            else:
                self.send(404, {"error": "Not found."})

        def do_POST(self):
            if not self.local(): return
            # A custom header cannot be sent cross-site without CORS approval, which we never give.
            if self.headers.get("X-NetLab") != "1":
                return self.send(403, {"error": "Missing X-NetLab header."})
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            kind = u.path.removeprefix("/api/")
            try:
                n = int(self.headers.get("Content-Length", 0))
                if not 0 <= n <= MAX_UPLOAD:
                    return self.send(413, {"error": "File too large (limit 100 MB)."})
                body = self.rfile.read(n)
                if len(body) != n:
                    return self.send(400, {"error": "Incomplete request body."})
                if kind == "pcap":
                    result, label = pcap.analyse_bytes(body), q.get("label", "")
                elif kind in ("survey", "coverage"):
                    p = json.loads(body)
                    result, label = {"rows": p["rows"]}, p.get("label", "")
                elif kind in acts:
                    p = json.loads(body or b"{}")
                    result, label = acts[kind](p), p.get("label", "")
                else:
                    return self.send(404, {"error": "Unknown action."})
                if kind not in NOT_SAVED:
                    result["run_id"] = store.save(kind, str(label)[:100], result)
                self.send(200, result)
            except (ValueError, KeyError, TypeError, OSError) as e:
                self.send(400, {"error": f"Missing field {e}" if isinstance(e, KeyError) else str(e)})
            except Exception:
                traceback.print_exc(file=sys.stderr)
                self.send(500, {"error": "Internal error. See the terminal."})

    class Server(ThreadingHTTPServer):
        # On Windows, address reuse would let a second (or old) NetLab share the port unnoticed.
        allow_reuse_address = not common.IS_WINDOWS
        daemon_threads = True
        block_on_close = False

        def __init__(self, *args, **kwargs):
            self._request_slots = threading.BoundedSemaphore(MAX_HTTP_WORKERS)
            super().__init__(*args, **kwargs)

        def process_request(self, request, client_address):
            if not self._request_slots.acquire(blocking=False):
                self.shutdown_request(request)
                return
            try:
                super().process_request(request, client_address)
            except Exception:
                self._request_slots.release()
                raise

        def process_request_thread(self, request, client_address):
            try:
                super().process_request_thread(request, client_address)
            finally:
                self._request_slots.release()

    return Server((host, port), Handler)
