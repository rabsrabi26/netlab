import json, os, runpy, socket, struct, tempfile, threading, time, unittest, urllib.request, urllib.error
from unittest import mock
from netlab import __version__, common, discovery, perf, wifi, snmp, pcap, server, services, task_manager
from netlab.store import Store

def eth_ip(proto, payload, src="10.0.0.1", dst="10.0.0.2"):
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0, 64, proto, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    return b"\0" * 12 + b"\x08\x00" + ip + payload

def tcp(seq, flags, data=b""):
    return eth_ip(6, struct.pack("!HHIIBBHHH", 5000, 80, seq, 0, 0x50, flags, 1000, 0, 0) + data)

def classic(frames):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i, f in enumerate(frames):
        out += struct.pack("<IIII", 100 + i, 0, len(f), len(f)) + f
    return out

def block(kind, body):
    body += b"\0" * (-len(body) % 4)
    return struct.pack("<II", kind, len(body) + 12) + body + struct.pack("<I", len(body) + 12)

class Tests(unittest.TestCase):
    def test_pcap_retransmission_and_syn(self):
        r = pcap.analyse_bytes(classic([tcp(1, 2), tcp(100, 24, b"abcd"), tcp(100, 24, b"abcd")]))
        self.assertEqual(r["summary"]["packets"], 3)
        text = " ".join(f["text"] for f in r["findings"])
        self.assertIn("retransmitted", text); self.assertIn("no SYN-ACK", text)

    def test_pcapng_and_truncated(self):
        f = tcp(1, 2)
        data = (block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)) +
                block(1, struct.pack("<HHI", 1, 0, 0)) +
                block(6, struct.pack("<IIIII", 0, 0, 5_000_000, len(f), len(f)) + f) +
                block(6, struct.pack("<IIIII", 0, 0, 6_000_000, 8, 8) + b"\0" * 8))
        r = pcap.analyse_bytes(data)
        self.assertEqual((r["summary"]["packets"], r["summary"]["duration_s"]), (2, 1.0))
        self.assertRaises(ValueError, pcap.analyse_bytes, b"garbage")

    def test_snmp_codec(self):
        oid = "1.3.6.1.2.1.31.1.1.1.6.1000"
        self.assertEqual(snmp.dec_oid(snmp.read_tlv(snmp.enc_oid(oid), 0)[1]), oid)
        bind = snmp.tlv(0x30, snmp.enc_oid(oid) + snmp.tlv(0x46, (2**40).to_bytes(6, "big")))
        pdu = snmp.tlv(0xA2, snmp.enc_int(7) + snmp.enc_int(0) + snmp.enc_int(0) + snmp.tlv(0x30, bind))
        msg = snmp.tlv(0x30, snmp.enc_int(1) + snmp.tlv(4, b"public") + pdu)
        self.assertEqual(snmp.parse_response(msg), (7, 0, oid, 0x46, 2**40))
        self.assertEqual(snmp.rate(10, 2**32 - 10, 1, 32), 160)

    def test_snmp_rejects_mismatched_community(self):
        oid = "1.3.6.1.2.1.1.1.0"
        bind = snmp.tlv(0x30, snmp.enc_oid(oid) + snmp.tlv(4, b"device"))
        pdu = snmp.tlv(
            0xA2,
            snmp.enc_int(7) + snmp.enc_int(0) +
            snmp.enc_int(0) + snmp.tlv(0x30, bind)
        )
        response = snmp.tlv(
            0x30,
            snmp.enc_int(1) + snmp.tlv(4, b"public") + pdu
        )

        self.assertEqual(
            snmp.parse_response(response, "public"),
            (7, 0, oid, 4, "device")
        )
        with self.assertRaisesRegex(ValueError, "community string does not match"):
            snmp.parse_response(response, "wrong-community")

    def test_snmp_rejects_malformed_ber(self):
        for packet in (b"", b"\x30", b"\x30\x80", b"\x30\x84\xff\xff\xff\xff"):
            with self.subTest(packet=packet):
                with self.assertRaises(ValueError):
                    snmp.read_tlv(packet, 0)

        with self.assertRaises(ValueError):
            snmp.dec_oid(b"\x81")
        with self.assertRaises(ValueError):
            snmp.parse_response(snmp.tlv(0x30, snmp.enc_int(1) + snmp.tlv(4, b"c") + snmp.tlv(0xA2, b"\x02")))
        with self.assertRaises(ValueError):
            snmp.parse_response(snmp.tlv(0x30, snmp.enc_int(1) + snmp.tlv(4, b"c") +
                                        snmp.tlv(0xA2, b"")) + b"trailing")

    def test_snmp_udp_ignores_datagrams_from_other_peers(self):
        agent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        rogue = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        agent.bind(("127.0.0.1", 0))
        client = snmp.Client("127.0.0.1", "c", agent.getsockname()[1])

        def respond():
            _, address = agent.recvfrom(1024)
            rogue.sendto(b"unexpected", address)
            agent.sendto(b"expected", address)

        worker = threading.Thread(target=respond, daemon=True)
        worker.start()
        try:
            self.assertEqual(client.exchange(b"request"), b"expected")
            worker.join(2)
            self.assertFalse(worker.is_alive())
        finally:
            client.sock.close()
            rogue.close()
            agent.close()

    def test_snmpv3_requires_privacy_when_configured(self):
        client = snmp.V3Client("127.0.0.1", "u", "authpass123", "privpass123")
        agent = snmp.V3Client("127.0.0.1", "u", "authpass123")
        client.sync(b"engine-1", 3, 100)
        agent.sync(b"engine-1", 3, 100)

        def auth_only_response(packet):
            outer = list(snmp.items(snmp.read_tlv(packet, 0)[1]))
            header = list(snmp.items(outer[1][1]))
            rid = int.from_bytes(header[0][1], "big", signed=True)
            bind = snmp.tlv(0x30, snmp.enc_oid("1.3.6.1.2.1.1.5.0") + snmp.tlv(4, b"device"))
            pdu = snmp.tlv(0xA2, snmp.enc_int(rid) + snmp.enc_int(0) +
                           snmp.enc_int(0) + snmp.tlv(0x30, bind))
            return agent.build(rid, pdu, secure=True)

        client.exchange = auth_only_response
        try:
            with self.assertRaisesRegex(ValueError, "not encrypted"):
                client.next("1.3.6.1.2.1.1.5")
        finally:
            client.sock.close()
            agent.sock.close()

    def test_wifi_parsers(self):
        n = wifi.parse_nmcli(r"Lab\:1:AA\:BB\:CC\:DD\:EE\:FF:2437 MHz:80:WPA2")
        self.assertEqual((n[0]["ssid"], n[0]["channel"], n[0]["signal_dbm"]), ("Lab:1", 6, -60))
        w = wifi.parse_netsh("SSID 1 : Home\n  Authentication : Open\n  BSSID 1 : aa:bb:cc:dd:ee:01\n"
                             "    Signal : 90%\n    Channel : 36\n  BSSID 2 : aa:bb:cc:dd:ee:02\n"
                             "    Signal : 40%\n    Band : 6 GHz\n    Channel : 37\n")
        self.assertEqual([(r["band"], r["channel"]) for r in w], [("5", 36), ("6", 37)])
        t = wifi.parse_termux(json.dumps([{"ssid": "x", "bssid": "a", "frequency_mhz": 2412, "rssi": -50}]))
        best = min(wifi.channel_scores(t, "2.4"), key=lambda c: c["score"])
        self.assertNotEqual(best["channel"], 1)

    def test_discovery(self):
        arp = discovery.parse_arp("  192.168.1.1   aa-bb-cc-dd-ee-ff   dynamic")
        self.assertEqual(arp["192.168.1.1"], "aa:bb:cc:dd:ee:ff")
        self.assertRaises(ValueError, discovery.scan, "8.8.8.0/24")
        self.assertRaises(ValueError, discovery.scan, "10.0.0.0/8")

    def test_perf(self):
        s = perf.stats([10, 20, None, 10], 4)
        self.assertEqual((s["loss_pct"], s["jitter_ms"], s["median_ms"]), (25.0, 10, 10))
        self.assertRaises(ValueError, perf.check_host, "-f")
        ready, port = threading.Event(), []
        threading.Thread(target=perf.serve_throughput, daemon=True,
                         args=(0, "127.0.0.1", lambda p: (port.append(p), ready.set()))).start()
        ready.wait(5)
        r = perf.throughput("127.0.0.1", port[0], 1)
        self.assertTrue(all(x["Mbps"] > 0 for x in r["rows"]))

    def test_version_is_in_changelog(self):
        path = os.path.join(os.path.dirname(__file__), "..", "CHANGELOG.md")
        with open(path, encoding="utf-8") as f:
            self.assertIn(f"## [{__version__}]", f.read())

    def test_ping_output_formats(self):
        for out, want in (("64 bytes from x: icmp_seq=1 ttl=64 time=0.42 ms", 0.42),
                          ("Reply from x: bytes=32 time<1ms TTL=128", 1.0),
                          ("Reply from x: bytes=32 time=23ms TTL=57", 23.0),
                          ("Reply from x: Destination host unreachable.", None)):
            with mock.patch.object(perf, "run", return_value=(0, out)), \
                 mock.patch.object(perf.shutil, "which", return_value="ping"):
                self.assertEqual(perf.latency("x", 1)["rows"][0]["ms"], want)

    def test_snmp_poll_against_fake_agent(self):
        def key(o): return [int(x) for x in o.split(".")]
        mib = {"1.3.6.1.2.1.1.5.0": (4, b"sw1")}
        for column, tag, val in (("name", 4, b"eth0"), ("speed", 0x42, 10**8), ("oper", 2, 1), ("in32", 0x41, 5),
                                 ("out32", 0x41, 5), ("in_errors", 0x41, 0), ("out_errors", 0x41, 0)):
            mib[snmp.COLUMNS[column] + ".1"] = (tag, val if tag == 4 else val.to_bytes(5, "big"))
        agent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); agent.bind(("127.0.0.1", 0))
        def serve():
            while True:
                try: data, addr = agent.recvfrom(4096)
                except OSError: return
                pdu = list(snmp.items(snmp.read_tlv(data, 0)[1]))[2][1]
                rid, _, _, binds = [v for _, v in snmp.items(pdu)]
                asked = snmp.dec_oid(next(snmp.items(next(snmp.items(binds))[1]))[1])
                after = sorted((o for o in mib if key(o) > key(asked)), key=key)
                oid, (tag, val) = (after[0], mib[after[0]]) if after else (asked, (0x82, b""))
                body = (snmp.tlv(2, rid) + snmp.enc_int(0) + snmp.enc_int(0) +
                        snmp.tlv(0x30, snmp.tlv(0x30, snmp.enc_oid(oid) + snmp.tlv(tag, val))))
                agent.sendto(snmp.tlv(0x30, snmp.enc_int(1) + snmp.tlv(4, b"c") + snmp.tlv(0xA2, body)), addr)
        threading.Thread(target=serve, daemon=True).start()
        r = snmp.poll("127.0.0.1", "c", 2, agent.getsockname()[1]); agent.close()
        self.assertEqual((r["device"]["name"], r["rows"][0]["status"], r["rows"][0]["speed_mbps"]), ("sw1", "up", 100.0))

    def test_server_and_store(self):
        with tempfile.TemporaryDirectory() as d:
            srv = server.make_server(0, os.path.join(d, "t.db"))
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            url = f"http://127.0.0.1:{srv.server_address[1]}"
            def call(path, data=None, headers={}):
                return urllib.request.urlopen(urllib.request.Request(url + path, data, headers), timeout=10).read()
            self.assertIn(b"NetLab", call("/"))
            for asset in ("/style.css", "/app.js", "/logo.svg"):
                self.assertTrue(call(asset))
            capability_data = json.loads(call("/api/capabilities"))
            self.assertEqual(capability_data["platform"], common.PLATFORM)
            self.assertEqual(len(capability_data["capabilities"]), 16)

            capability_ids = [
                item["id"] for item in capability_data["capabilities"]
            ]
            self.assertEqual(len(capability_ids), len(set(capability_ids)))

            valid_statuses = {
                "available", "permission_required", "limited",
                "unsupported", "unavailable"
            }
            for item in capability_data["capabilities"]:
                self.assertIn(item["status"], valid_statuses)
                self.assertEqual(item["available"], item["status"] == "available")
            with self.assertRaises(urllib.error.HTTPError) as c:
                call("/../server.py")
            self.assertEqual(c.exception.code, 404); c.exception.close()
            for headers, path, data in (({}, "/api/survey", b"{}"), ({"Host": "evil.test"}, "/", None)):
                with self.assertRaises(urllib.error.HTTPError) as c:
                    call(path, data, headers)
                self.assertEqual(c.exception.code, 403); c.exception.close()
            call("/api/survey", json.dumps({"rows": [{"ssid": "=cmd", "dbm": -40}]}).encode(), {"X-NetLab": "1"})
            self.assertIn("'=cmd,-40", call("/api/export?kind=survey").decode())
            pcap_response = json.loads(
                call("/api/pcap", classic([tcp(1, 2)]), {"X-NetLab": "1"})
            )
            self.assertIn("packets", pcap_response)
            self.assertEqual(
                pcap_response["normalized_result"]["action"],
                "pcap_analysis",
            )
            self.assertEqual(
                pcap_response["normalized_result"]["legacy"]["data"]["packets"],
                pcap_response["packets"],
            )
            srv.shutdown(); srv.server_close()

    def test_http_task_api(self):
        with tempfile.TemporaryDirectory() as d:
            srv = server.make_server(0, os.path.join(d, "tasks.db"))
            srv.application.services.action_registry["http_test"] = (
                lambda params: {"ok": True}
            )
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            url = f"http://127.0.0.1:{srv.server_address[1]}"

            def request(path, data=None, headers=None):
                return urllib.request.urlopen(
                    urllib.request.Request(url + path, data, headers or {}),
                    timeout=10
                )

            def expect_error(path, code, data=None, headers=None):
                with self.assertRaises(urllib.error.HTTPError) as caught:
                    request(path, data, headers)
                self.assertEqual(caught.exception.code, code)
                try:
                    return json.loads(caught.exception.read())
                finally:
                    caught.exception.close()

            post_headers = {"X-NetLab": "1"}
            try:
                # Submission must return an accepted task snapshot.
                payload = json.dumps({
                    "action": "http_test",
                    "params": {},
                    "label": "HTTP task API test"
                }).encode()
                with request("/api/tasks", payload, post_headers) as response:
                    self.assertEqual(response.status, 202)
                    submitted = json.loads(response.read())

                task_id = submitted["task_id"]
                self.assertEqual(submitted["action"], "http_test")
                self.assertEqual(submitted["label"], "HTTP task API test")
                self.assertIn(submitted["state"], {
                    "queued", "running", "completed", "failed"
                })

                # Listing and individual lookup must expose the same task.
                with request("/api/tasks") as response:
                    listing = json.loads(response.read())
                self.assertIn(
                    task_id,
                    [item["task_id"] for item in listing["tasks"]]
                )

                with request(f"/api/tasks?id={task_id}") as response:
                    fetched = json.loads(response.read())
                self.assertEqual(fetched["task_id"], task_id)

                # Wait for this quick action to become terminal.
                deadline = time.monotonic() + 8
                while time.monotonic() < deadline:
                    with request(f"/api/tasks?id={task_id}") as response:
                        fetched = json.loads(response.read())
                    if fetched["state"] in {"completed", "failed", "cancelled"}:
                        break
                    time.sleep(0.05)
                self.assertEqual(fetched["state"], "completed", fetched)
                self.assertEqual(fetched["result"]["ok"], True)
                self.assertIn("run_id", fetched["result"])
                self.assertEqual(
                    fetched["result"]["normalized_result"]["action"],
                    "http_test",
                )
                self.assertEqual(
                    fetched["result"]["normalized_result"]["legacy"]["data"]["ok"],
                    True,
                )

                # The synchronous action API retains legacy top-level fields.
                with request(
                    "/api/http_test",
                    json.dumps({"target": "example"}).encode(),
                    post_headers,
                ) as response:
                    direct = json.loads(response.read())
                self.assertEqual(direct["ok"], True)
                self.assertIn("run_id", direct)
                self.assertEqual(
                    direct["normalized_result"]["action"],
                    "http_test",
                )

                # A terminal task cannot be cancelled again.
                error = expect_error(
                    f"/api/tasks/cancel?id={task_id}",
                    409,
                    b"",
                    post_headers
                )
                self.assertEqual(error["task"]["task_id"], task_id)

                # Missing, blank, and unknown IDs must not return the task list.
                expect_error("/api/tasks?id=", 400)
                expect_error("/api/tasks?id=does-not-exist", 404)
                expect_error(
                    "/api/tasks/cancel?id=does-not-exist",
                    404,
                    b"",
                    post_headers
                )
                expect_error(
                    "/api/tasks/cancel",
                    400,
                    b"",
                    post_headers
                )

                # Invalid request bodies and unknown actions are client errors.
                expect_error("/api/tasks", 400, b"{", post_headers)
                expect_error(
                    "/api/tasks",
                    400,
                    json.dumps({"action": "not-a-real-action"}).encode(),
                    post_headers
                )
                expect_error(
                    "/api/tasks",
                    400,
                    json.dumps({"action": "usage", "params": []}).encode(),
                    post_headers
                )

                # The existing cross-site request guard also applies here.
                expect_error(
                    "/api/tasks",
                    403,
                    json.dumps({"action": "usage"}).encode()
                )
            finally:
                srv.shutdown()
                srv.server_close()


    def test_http_task_api_successful_running_task_cancellation(self):
        with tempfile.TemporaryDirectory() as d:
            srv = server.make_server(0, os.path.join(d, "task-cancel.db"))
            started = threading.Event()
            release = threading.Event()

            def blocking_action(params):
                started.set()
                release.wait(10)
                return {"ok": True}

            srv.application.services.action_registry["http_block"] = (
                blocking_action
            )
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            url = f"http://127.0.0.1:{srv.server_address[1]}"
            headers = {"X-NetLab": "1"}

            def request(path, data=None, request_headers=None):
                return urllib.request.urlopen(
                    urllib.request.Request(
                        url + path,
                        data,
                        request_headers or {}
                    ),
                    timeout=10
                )

            try:
                payload = json.dumps({
                    "action": "http_block",
                    "params": {},
                    "label": "HTTP cancellation test"
                }).encode()

                with request("/api/tasks", payload, headers) as response:
                    self.assertEqual(response.status, 202)
                    submitted = json.loads(response.read())

                task_id = submitted["task_id"]

                # Do not request cancellation until the worker is running.
                self.assertTrue(
                    started.wait(5),
                    "The task did not start within the expected time."
                )

                try:
                    with request(
                        f"/api/tasks/cancel?id={task_id}",
                        b"",
                        headers
                    ) as response:
                        self.assertEqual(response.status, 202)
                        cancelled_request = json.loads(response.read())

                    self.assertEqual(
                        cancelled_request["task_id"],
                        task_id
                    )
                    self.assertTrue(
                        cancelled_request["cancellation_requested"],
                        cancelled_request
                    )

                finally:
                    # Always release the worker, including on assertion failure.
                    release.set()

                # Running cancellation is cooperative: it takes effect when
                # the action returns and the task manager processes the request.
                deadline = time.monotonic() + 8
                while time.monotonic() < deadline:
                    with request(f"/api/tasks?id={task_id}") as response:
                        current = json.loads(response.read())

                    if current["state"] == "cancelled":
                        break

                    time.sleep(0.05)

                self.assertEqual(current["state"], "cancelled", current)

            finally:
                release.set()
                srv.shutdown()
                srv.server_close()

    def test_http_task_api_queue_full_and_closed(self):
        with tempfile.TemporaryDirectory() as d:
            srv = server.make_server(0, os.path.join(d, "task-errors.db"))
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            url = f"http://127.0.0.1:{srv.server_address[1]}"
            payload = json.dumps({"action": "usage"}).encode()
            headers = {"X-NetLab": "1"}

            def submit():
                return urllib.request.urlopen(
                    urllib.request.Request(
                        url + "/api/tasks",
                        payload,
                        headers
                    ),
                    timeout=10
                )

            try:
                with mock.patch.object(
                    services.NetLabServices,
                    "submit_task",
                    side_effect=task_manager.TaskQueueFullError(
                        "The task queue is full. Try again later."
                    )
                ):
                    with self.assertRaises(urllib.error.HTTPError) as caught:
                        submit()
                    self.assertEqual(caught.exception.code, 429)
                    self.assertIn("queue is full", caught.exception.read().decode())
                    caught.exception.close()

                with mock.patch.object(
                    services.NetLabServices,
                    "submit_task",
                    side_effect=task_manager.TaskManagerClosedError(
                        "The task manager is shutting down."
                    )
                ):
                    with self.assertRaises(urllib.error.HTTPError) as caught:
                        submit()
                    self.assertEqual(caught.exception.code, 503)
                    self.assertIn("shutting down", caught.exception.read().decode())
                    caught.exception.close()
            finally:
                srv.shutdown()
                srv.server_close()

    def test_server_disconnects_inactive_request(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.object(server, "HTTP_REQUEST_TIMEOUT", 0.2):
                srv = server.make_server(0, os.path.join(d, "timeout.db"))
                threading.Thread(target=srv.serve_forever, daemon=True).start()
                client = socket.create_connection(srv.server_address, timeout=3)
                try:
                    client.settimeout(3)
                    client.sendall(b"GET / HTTP/1.1\r\n")
                    try:
                        received = client.recv(1)
                    except ConnectionResetError:
                        received = b""
                    self.assertEqual(received, b"")
                finally:
                    client.close()
                    srv.shutdown()
                    srv.server_close()

    def test_server_rejects_incomplete_post_body(self):
        with tempfile.TemporaryDirectory() as d:
            srv = server.make_server(0, os.path.join(d, "incomplete.db"))
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            client = socket.create_connection(srv.server_address, timeout=5)
            try:
                client.settimeout(5)
                port = srv.server_address[1]
                request = (
                    f"POST /api/survey HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    "X-NetLab: 1\r\n"
                    "Content-Length: 10\r\n"
                    "Connection: close\r\n"
                    "\r\n"
                    "{}"
                ).encode()
                client.sendall(request)
                client.shutdown(socket.SHUT_WR)

                response = bytearray()
                while True:
                    chunk = client.recv(4096)
                    if not chunk:
                        break
                    response.extend(chunk)

                self.assertTrue(
                    response.startswith(b"HTTP/1.0 400"),
                    response[:200]
                )
                self.assertIn(b"Incomplete request body", response)
            finally:
                client.close()
                srv.shutdown()
                srv.server_close()

    def test_server_enforces_http_worker_limit(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.object(server, "MAX_HTTP_WORKERS", 1):
                srv = server.make_server(0, os.path.join(d, "workers.db"))

            threading.Thread(target=srv.serve_forever, daemon=True).start()
            first = socket.create_connection(srv.server_address, timeout=5)
            excess = None
            try:
                excess = socket.create_connection(srv.server_address, timeout=5)
                excess.settimeout(3)
                try:
                    received = excess.recv(1)
                except ConnectionResetError:
                    received = b""
                self.assertEqual(received, b"")

                first.close()
                first = None

                url = f"http://127.0.0.1:{srv.server_address[1]}/"
                with urllib.request.urlopen(url, timeout=5) as response:
                    self.assertIn(b"NetLab", response.read())
            finally:
                if excess is not None:
                    excess.close()
                if first is not None:
                    first.close()
                srv.shutdown()
                srv.server_close()

    def test_server_configures_receiver_with_dashboard_network(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.object(
                server.perf, "Receiver"
            ) as receiver_class:
                receiver_class.return_value = mock.Mock()

                srv = server.make_server(
                    0,
                    os.path.join(d, "receiver.db"),
                    host="127.0.0.1",
                    allowed_network="127.0.0.0/8"
                )

                receiver_class.assert_called_once_with(
                    host="127.0.0.1",
                    allowed_network=mock.ANY
                )
                configured_network = receiver_class.call_args.kwargs[
                    "allowed_network"
                ]
                self.assertEqual(
                    str(configured_network), "127.0.0.0/8"
                )

                srv.server_close()
                srv.server_close()

                receiver_class.return_value.stop.assert_called_once_with()

    def test_server_lan_mode_requires_exact_host_and_allowed_subnet(self):
        with tempfile.TemporaryDirectory() as d:
            srv = server.make_server(
                0, os.path.join(d, "lan.db"),
                host="127.0.0.1", allowed_network="127.0.0.0/8"
            )
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            url = f"http://127.0.0.1:{srv.server_address[1]}"
            try:
                request = urllib.request.Request(url + "/", headers={"Host": f"127.0.0.1:{srv.server_address[1]}"})
                self.assertIn(b"NetLab", urllib.request.urlopen(request, timeout=5).read())

                request = urllib.request.Request(url + "/", headers={"Host": f"localhost:{srv.server_address[1]}"})
                with self.assertRaises(urllib.error.HTTPError) as c:
                    urllib.request.urlopen(request, timeout=5)
                self.assertEqual(c.exception.code, 403)
                c.exception.close()
            finally:
                srv.shutdown()
                srv.server_close()

    def test_server_lan_mode_rejects_bind_outside_allowed_subnet(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):
                server.make_server(
                    0, os.path.join(d, "lan.db"),
                    host="127.0.0.1", allowed_network="192.168.68.0/24"
                )

class RunCliTests(unittest.TestCase):
    def run_cli(self, *args):
        script = os.path.join(
            os.path.dirname(os.path.dirname(__file__)),
            "run.py"
        )
        with mock.patch("sys.argv", ["run.py", *args]):
            runpy.run_path(script, run_name="__main__")

    def test_portable_windows_build_defaults_to_desktop(self):
        with mock.patch("sys.frozen", True, create=True):
            with mock.patch("sys.platform", "win32"):
                with mock.patch("os.path.isfile", return_value=True):
                    with mock.patch("netlab.desktop.launch") as launch:
                        with self.assertRaises(SystemExit) as result:
                            self.run_cli()

        self.assertEqual(result.exception.code, 0)
        launch.assert_called_once_with(db_path=None)

    def test_desktop_mode_dispatches_to_launcher(self):
        with mock.patch("netlab.desktop.launch") as launch:
            with self.assertRaises(SystemExit) as result:
                self.run_cli("--desktop", "--db", "custom.db")

        self.assertEqual(result.exception.code, 0)
        launch.assert_called_once_with(db_path="custom.db")

    def test_desktop_mode_rejects_lan(self):
        with mock.patch("netlab.desktop.launch") as launch:
            with self.assertRaises(SystemExit) as result:
                self.run_cli("--desktop", "--lan")

        self.assertEqual(result.exception.code, 2)
        launch.assert_not_called()

    def test_desktop_mode_rejects_throughput_server(self):
        with mock.patch("netlab.desktop.launch") as launch:
            with self.assertRaises(SystemExit) as result:
                self.run_cli("--desktop", "--throughput-server")

        self.assertEqual(result.exception.code, 2)
        launch.assert_not_called()

    def test_throughput_server_defaults_to_localhost(self):
        with mock.patch.object(
            perf, "serve_throughput", side_effect=KeyboardInterrupt
        ) as serve:
            self.run_cli("--throughput-server")

        serve.assert_called_once_with(
            host="127.0.0.1",
            allowed_network=None
        )

    def test_throughput_server_lan_uses_detected_subnet(self):
        detected = {
            "ip": "192.168.68.105",
            "subnet": "192.168.68.0/24",
            "subnet_note": ""
        }

        with mock.patch.object(
            discovery, "local_subnet", return_value=detected
        ) as detect:
            with mock.patch.object(
                perf, "serve_throughput", side_effect=KeyboardInterrupt
            ) as serve:
                self.run_cli("--throughput-server", "--lan")

        detect.assert_called_once_with()
        serve.assert_called_once_with(
            host="192.168.68.105",
            allowed_network="192.168.68.0/24"
        )

    def test_throughput_server_lan_rejects_missing_subnet(self):
        unavailable = {
            "ip": None,
            "subnet": None,
            "subnet_note": "Private network unavailable."
        }

        with mock.patch.object(
            discovery, "local_subnet", return_value=unavailable
        ):
            with mock.patch.object(
                perf, "serve_throughput"
            ) as serve:
                with self.assertRaisesRegex(
                    SystemExit, "Private network unavailable"
                ):
                    self.run_cli("--throughput-server", "--lan")

        serve.assert_not_called()


if __name__ == "__main__":
    unittest.main()
