import ipaddress, json, os, sys, threading, traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
from . import bootstrap, common, discovery, perf
from .store import Store
from .task_manager import TaskQueueFullError, TaskManagerClosedError

WEB = os.path.join(os.path.dirname(__file__), "web")
# Only these files are served; request paths are never turned into file paths.
STATIC = {"/": ("index.html", "text/html"), "/style.css": ("style.css", "text/css"),
          "/app.js": ("app.js", "text/javascript"), "/logo.svg": ("logo.svg", "image/svg+xml"),
          "/manifest.json": ("manifest.json", "application/manifest+json")}

CSP = "default-src 'self'; img-src 'self' blob: data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'"
MAX_UPLOAD = 100 * 1024 * 1024
HTTP_REQUEST_TIMEOUT = 15
MAX_HTTP_WORKERS = 16

def actions(store, data_dir, receiver):
    """Compatibility wrapper for the shared application service registry."""
    from .services import NetLabServices

    service = NetLabServices(store, data_dir, receiver)
    try:
        return service.action_registry
    finally:
        service.close()

def make_server(port, db_path, host="127.0.0.1", allowed_network=None, data_dir=None):
    network = ipaddress.ip_network(allowed_network, strict=False) if allowed_network else None
    if network:
        address = ipaddress.ip_address(host)
        if network.version != 4 or address not in network or not network.is_private:
            raise ValueError("LAN mode requires a private IPv4 bind address inside the allowed subnet.")

    application = bootstrap.create_application(
        db_path,
        data_dir=(os.path.dirname(os.path.abspath(db_path)) if data_dir is None else data_dir),
        receiver_factory=perf.Receiver,
        receiver_kwargs={
            "host": host,
            "allowed_network": network,
        },
    )
    service = application.services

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
            q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
            if u.path in STATIC:
                name, ctype = STATIC[u.path]
                with open(os.path.join(WEB, name), "rb") as f:
                    self.send(200, f.read(), ctype + "; charset=utf-8",
                              [("Content-Security-Policy", CSP)])
            elif u.path == "/api/tasks":
                if "id" in q:
                    task_id = q["id"]
                    if not task_id:
                        return self.send(400, {"error": "A task ID is required."})
                    task = service.get_task(task_id)
                    self.send(200 if task else 404, task or {"error": "Task not found."})
                else:
                    self.send(200, {"tasks": service.list_tasks()})
            elif u.path == "/api/info":
                self.send(200, service.get_info())
            elif u.path == "/api/capabilities":
                self.send(200, service.get_capabilities())
            elif u.path == "/api/history":
                self.send(200, service.get_history())
            elif u.path == "/api/run" and q.get("id", "").isdigit():
                r = service.get_run(int(q["id"]))
                self.send(200 if r else 404, r or {"error": "Not found."})
            elif u.path == "/api/export" and q.get("kind", "").isalpha():
                self.send(200, service.export_history(q["kind"]), "text/csv; charset=utf-8",
                          [("Content-Disposition", f'attachment; filename="netlab-{q["kind"]}.csv"')])
            else:
                self.send(404, {"error": "Not found."})
        def do_POST(self):
            if not self.local(): return
            # A custom header cannot be sent cross-site without CORS approval, which we never give.
            if self.headers.get("X-NetLab") != "1":
                return self.send(403, {"error": "Missing X-NetLab header."})
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
            kind = u.path.removeprefix("/api/")
            try:
                n = int(self.headers.get("Content-Length", 0))
                if not 0 <= n <= MAX_UPLOAD:
                    return self.send(413, {"error": "File too large (limit 100 MB)."})
                body = self.rfile.read(n)
                if len(body) != n:
                    return self.send(400, {"error": "Incomplete request body."})

                if kind == "tasks":
                    p = json.loads(body or b"{}")
                    if not isinstance(p, dict):
                        raise ValueError("Request body must be a JSON object.")

                    action = p.get("action")
                    if not isinstance(action, str) or not action.strip():
                        raise ValueError("A task action is required.")

                    params = p.get("params", {})
                    if not isinstance(params, dict):
                        raise ValueError("Task params must be a JSON object.")

                    label = p.get("label", "")
                    if not isinstance(label, str):
                        raise ValueError("Task label must be a string.")

                    task_id = service.submit_task(action, params, label)
                    return self.send(202, service.get_task(task_id))
                elif kind == "tasks/cancel":
                    task_id = q.get("id", "")
                    if not task_id:
                        return self.send(400, {"error": "A task ID is required."})

                    task = service.get_task(task_id)
                    if task is None:
                        return self.send(404, {"error": "Task not found."})

                    if not service.cancel_task(task_id):
                        task = service.get_task(task_id)
                        return self.send(
                            409,
                            {"error": "Task is already terminal.", "task": task}
                        )

                    return self.send(202, service.get_task(task_id))
                elif kind == "pcap":
                    result = service.analyse_pcap(body)
                    result["run_id"] = service.save_result(
                        kind, q.get("label", ""), result
                    )
                    result = service.add_normalized_result(
                        "pcap_analysis", result, label=q.get("label", "")
                    )
                elif kind in ("survey", "coverage"):
                    p = json.loads(body)
                    label = p.get("label", "")
                    run_id = service.save_rows(kind, p["rows"], label)
                    result = {"rows": p["rows"], "run_id": run_id}
                elif kind in service.action_registry:
                    p = json.loads(body or b"{}")
                    result = service.run_action(kind, p, p.get("label", ""))
                else:
                    return self.send(404, {"error": "Unknown action."})

                self.send(200, result)
            except TaskQueueFullError as e:
                self.send(429, {"error": str(e)})
            except TaskManagerClosedError as e:
                self.send(503, {"error": str(e)})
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
            self.application = application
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

        def server_close(self):
            try:
                super().server_close()
            finally:
                self.application.close()

    try:
        return Server((host, port), Handler)
    except BaseException as error:
        try:
            application.close()
        except BaseException as cleanup_error:
            raise error from cleanup_error
        raise
