import json, os, sys, traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
from . import __version__, discovery, perf, wifi, snmp, pcap
from .store import Store

WEB = os.path.join(os.path.dirname(__file__), "web")
# Only these files are served; request paths are never turned into file paths.
STATIC = {"/": ("index.html", "text/html"), "/style.css": ("style.css", "text/css"),
          "/app.js": ("app.js", "text/javascript"), "/logo.svg": ("logo.svg", "image/svg+xml")}
CSP = "default-src 'self'; img-src 'self' blob: data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'"
MAX_UPLOAD = 100 * 1024 * 1024

def actions(store, captures):
    def live(p):
        os.makedirs(captures, exist_ok=True)
        name = os.path.join(captures, f"capture-{os.urandom(4).hex()}.pcap")
        r = pcap.capture(p.get("interface", ""), p.get("seconds", 10), name)
        r["saved_to"] = name
        return r
    return {
        "discovery": lambda p: discovery.scan(p["subnet"], store.known_devices(), p.get("ports", True)),
        "latency": lambda p: perf.latency(p["host"], p.get("count", 20), p.get("method", "ping"), p.get("port", 443)),
        "dns": lambda p: perf.dns_test(p["host"]),
        "throughput": lambda p: perf.throughput(p["host"], p.get("port", 5301), p.get("seconds", 5)),
        "wifi": lambda p: wifi.scan(),
        "snmp": lambda p: snmp.poll(p["host"], p["community"], p.get("seconds", 10)),
        "capture": live,
    }

def make_server(port, db_path):
    store = Store(db_path)
    acts = actions(store, os.path.join(os.path.dirname(os.path.abspath(db_path)), "captures"))

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a): pass

        def send(self, code, body, ctype="application/json", extra=()):
            if not isinstance(body, bytes):
                body = (body if isinstance(body, str) else json.dumps(body)).encode()
            self.send_response(code)
            for k, v in (("Content-Type", ctype), ("Content-Length", str(len(body))),
                         ("X-Content-Type-Options", "nosniff"), *extra):
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def local(self):
            # Blocks DNS-rebinding: only accept requests addressed to this machine.
            p = self.server.server_address[1]
            if self.headers.get("Host") in (f"127.0.0.1:{p}", f"localhost:{p}"):
                return True
            self.send(403, {"error": "Forbidden host."})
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
                self.send(200, {**discovery.local_subnet(), "version": __version__})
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
                if kind == "pcap":
                    result, label = pcap.analyse_bytes(body), q.get("label", "")
                elif kind == "survey":
                    p = json.loads(body)
                    result, label = {"rows": p["rows"]}, p.get("label", "")
                elif kind in acts:
                    p = json.loads(body or b"{}")
                    result, label = acts[kind](p), p.get("label", "")
                else:
                    return self.send(404, {"error": "Unknown action."})
                result["run_id"] = store.save(kind, str(label)[:100], result)
                self.send(200, result)
            except (ValueError, KeyError, TypeError, OSError) as e:
                self.send(400, {"error": f"Missing field {e}" if isinstance(e, KeyError) else str(e)})
            except Exception:
                traceback.print_exc(file=sys.stderr)
                self.send(500, {"error": "Internal error. See the terminal."})

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)
