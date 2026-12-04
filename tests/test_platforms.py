import ctypes, json, os, socket, struct, tempfile, threading, time, unittest, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from netlab import aes, common, discovery, ieee80211, mobile, pcap, perf, server, snmp, wifi, winwlan
from tests.test_netlab import classic

H = bytes.fromhex

def ie(eid, body):
    return bytes([eid, len(body)]) + body

RSN_SAE = ie(48, H("0100000fac040100000fac040100000fac080000"))
BEACON_IES = ie(0, b"Lab") + ie(3, bytes([6])) + RSN_SAE

class Crypto(unittest.TestCase):
    def test_aes_vectors(self):
        keys = aes.expand_key(H("000102030405060708090a0b0c0d0e0f"))  # FIPS-197 C.1
        self.assertEqual(aes.encrypt_block(H("00112233445566778899aabbccddeeff"), keys),
                         H("69c4e0d86a7b0430d8cdb78070b4c55a"))
        key, iv = H("2b7e151628aed2a6abf7158809cf4f3c"), H("000102030405060708090a0b0c0d0e0f")
        plain = H("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51")  # SP 800-38A F.3.13
        secret = H("3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b")
        self.assertEqual(aes.cfb(key, iv, plain), secret)
        self.assertEqual(aes.cfb(key, iv, secret[:21], decrypt=True), plain[:21])

    def test_usm_key_vectors(self):  # RFC 3414 A.3
        engine = H("000000000000000000000002")
        for name, want in (("MD5", "526f5eed9fcce26f8964c2930787d82b"),
                           ("SHA", "6695febc9288e36282235fc7151f128497b38f3f")):
            self.assertEqual(snmp.localized_key("maplesyrup", engine, snmp.AUTH[name][0]).hex(), want)

    def test_snmpv3_auth_offset_targets_only_mac_field(self):
        duplicate = b"ABCD"
        engine = b"engine-1"

        usm = snmp.tlv(
            0x30,
            snmp.tlv(4, engine) +
            snmp.enc_int(1) +
            snmp.enc_int(2) +
            snmp.tlv(4, duplicate) +
            snmp.tlv(4, duplicate) +
            snmp.tlv(4, b"12345678")
        )
        header = snmp.tlv(
            0x30,
            snmp.enc_int(7) +
            snmp.enc_int(65507) +
            snmp.tlv(4, b"\x01") +
            snmp.enc_int(3)
        )
        scoped = snmp.tlv(
            0x30,
            snmp.tlv(4, engine) +
            snmp.tlv(4, b"") +
            snmp.next_pdu(7, "1.3.6")
        )
        packet = snmp.tlv(
            0x30,
            snmp.enc_int(3) +
            header +
            snmp.tlv(4, usm) +
            scoped
        )

        offset = snmp._auth_value_offset(packet)

        self.assertEqual(offset, packet.rfind(duplicate))
        normalized = bytearray(packet)
        normalized[offset:offset + len(duplicate)] = bytes(len(duplicate))

        self.assertEqual(packet[offset:offset + 4], duplicate)
        self.assertIn(duplicate, normalized)
        self.assertEqual(normalized[offset:offset + 4], bytes(4))

    def test_snmpv3_exchange(self):
        """Client against an in-memory agent: discovery, authentication, privacy, tamper check."""
        def make(proto):
            return snmp.V3Client("127.0.0.1", "u", "authpass123", "privpass123", proto)
        for proto in snmp.AUTH:
            client, agent = make(proto), make(proto)
            agent.sync(b"engine-1", 3, 100)
            def exchange(packet):
                _, msg, _ = snmp.read_tlv(packet, 0)
                if agent.engine not in packet:  # discovery
                    usm_oid, tag = "1.3.6.1.6.3.15.1.1.4.0", 0xA8
                    rid = int.from_bytes(list(snmp.items(list(snmp.items(msg))[1][1]))[0][1], "big")
                    secure = False
                else:
                    *_, (rid, _, asked, _, _) = agent.parse(packet)
                    usm_oid, tag, secure = asked + ".1", 0xA2, True
                bind = snmp.tlv(0x30, snmp.enc_oid(usm_oid) + snmp.tlv(4, b"hello"))
                pdu = snmp.tlv(tag, snmp.enc_int(rid) + snmp.enc_int(0) + snmp.enc_int(0) + snmp.tlv(0x30, bind))
                return agent.build(rid, pdu, secure=secure) if secure else report(agent, rid, pdu)
            def report(a, rid, pdu):
                usm = snmp.tlv(0x30, snmp.tlv(4, a.engine) + snmp.enc_int(3) + snmp.enc_int(100) + snmp.tlv(4, b"") * 3)
                head = snmp.tlv(0x30, snmp.enc_int(rid) + snmp.enc_int(65507) + snmp.tlv(4, b"\0") + snmp.enc_int(3))
                scoped = snmp.tlv(0x30, snmp.tlv(4, a.engine) + snmp.tlv(4, b"") + pdu)
                return snmp.tlv(0x30, snmp.enc_int(3) + head + snmp.tlv(4, usm) + scoped)
            client.exchange = exchange
            self.assertEqual(client.next("1.3.6.1.2.1.1.5")[::2], ("1.3.6.1.2.1.1.5.1", "hello"))
            packet = agent.build(1, snmp.next_pdu(1, "1.3.6"))
            with self.assertRaises(ValueError):
                client.parse(packet[:-1] + bytes([packet[-1] ^ 1]))
            client.sock.close(); agent.sock.close()
        self.assertRaises(ValueError, snmp.V3Client, "127.0.0.1", "u", "short")

    def test_snmpv3_time_window_report_resynchronizes_with_privacy(self):
        for proto in snmp.AUTH:
            with self.subTest(protocol=proto):
                client = snmp.V3Client("127.0.0.1", "u", "authpass123", "privpass123", proto)
                report_agent = snmp.V3Client("127.0.0.1", "u", "authpass123", auth_protocol=proto)
                response_agent = snmp.V3Client("127.0.0.1", "u", "authpass123", "privpass123", proto)
                try:
                    client.sync(b"engine-1", 3, 100)
                    report_agent.sync(b"engine-1", 4, 200)
                    response_agent.sync(b"engine-1", 4, 200)
                    requests = []

                    def exchange(packet):
                        fields = list(snmp.items(snmp.read_tlv(packet, 0)[1]))
                        header = list(snmp.items(fields[1][1]))
                        rid = int.from_bytes(header[0][1], "big", signed=True)
                        flags = header[2][1][0]
                        requests.append((rid, flags))
                        self.assertTrue(flags & 1)
                        self.assertTrue(flags & 2)

                        if len(requests) == 1:
                            bind = snmp.tlv(
                                0x30,
                                snmp.enc_oid("1.3.6.1.6.3.15.1.1.2.0") +
                                snmp.tlv(0x41, b"\x01")
                            )
                            report = snmp.tlv(
                                0xA8,
                                snmp.enc_int(rid) + snmp.enc_int(0) +
                                snmp.enc_int(0) + snmp.tlv(0x30, bind)
                            )
                            return report_agent.build(rid, report, secure=True)

                        self.assertEqual(client.boots, 4)
                        self.assertEqual(client.engine_time, 200)

                        bind = snmp.tlv(
                            0x30,
                            snmp.enc_oid("1.3.6.1.2.1.1.5.1") +
                            snmp.tlv(4, b"recovered")
                        )
                        response = snmp.tlv(
                            0xA2,
                            snmp.enc_int(rid) + snmp.enc_int(0) +
                            snmp.enc_int(0) + snmp.tlv(0x30, bind)
                        )
                        return response_agent.build(rid, response, secure=True)

                    client.exchange = exchange
                    self.assertEqual(
                        client.next("1.3.6.1.2.1.1.5")[::2],
                        ("1.3.6.1.2.1.1.5.1", "recovered")
                    )
                    self.assertEqual(len(requests), 2)
                    self.assertEqual(client.boots, 4)
                    self.assertEqual(client.engine_time, 200)
                finally:
                    client.sock.close()
                    report_agent.sock.close()
                    response_agent.sock.close()

    def test_snmpv3_reports_require_matching_identifiers(self):
        for mismatch in ("request_id", "message_id"):
            with self.subTest(mismatch=mismatch):
                client = snmp.V3Client("127.0.0.1", "u")
                client.sync(b"engine-1", 1, 100)
                client.last_msg_id = None

                def exchange(packet):
                    fields = list(snmp.items(snmp.read_tlv(packet, 0)[1]))
                    header = list(snmp.items(fields[1][1]))
                    rid = int.from_bytes(header[0][1], "big", signed=True)
                    client.test_rid = rid
                    return b"response"

                def parse(_data):
                    rid = client.test_rid
                    response_rid = rid + 1 if mismatch == "request_id" else rid
                    response_msg_id = rid + 1 if mismatch == "message_id" else rid
                    client.last_msg_id = response_msg_id
                    return (
                        b"engine-1", 2, 200, 0, 0xA8,
                        (response_rid, 0, "1.3.6.1.6.3.15.1.1.2.0", 0x41, 1)
                    )

                client.exchange = exchange
                client.parse = parse

                with mock.patch.object(client, "sync") as sync:
                    try:
                        with self.assertRaisesRegex(ValueError, "No SNMP reply"):
                            client.next("1.3.6.1.2.1.1.5")
                        sync.assert_not_called()
                    finally:
                        client.sock.close()

class Wireless(unittest.TestCase):
    def test_information_elements(self):
        d = ieee80211.describe(BEACON_IES + ie(61, bytes([6, 1]) + bytes(20)))
        self.assertEqual((d["ssid"], d["channel"], d["width_mhz"], d["security"]), ("Lab", 6, 40, "WPA3"))
        self.assertEqual(ieee80211.describe(ie(0, b"x"))["security"], "Open")
        self.assertEqual(ieee80211.describe(ie(0, b"x"), 0x10)["security"], "WEP")

    def test_monitor_capture(self):
        radiotap = struct.pack("<BBHIBBHHbx", 0, 0, 16, 0x2E, 0, 2, 2437, 0, -52)
        radiotap = radiotap[:2] + struct.pack("<H", len(radiotap)) + radiotap[4:]
        ap = H("aabbccddeeff")
        beacon = H("80000000") + b"\xff" * 6 + ap + ap + H("0000") + bytes(8) + H("64001100") + BEACON_IES
        deauth = H("c0080000") + H("112233445566") + ap + ap + H("0000") + H("0700")
        data = bytearray(classic([radiotap + beacon] + [radiotap + deauth] * 12))
        data[20:24] = struct.pack("<I", 127)
        r = pcap.analyse_bytes(bytes(data))
        a = r["access_points"][0]
        self.assertEqual((a["ssid"], a["channel"], a["security"], a["avg_signal_dbm"]), ("Lab", 6, "WPA3", -52))
        self.assertEqual((r["deauths"][0]["frames"], r["deauths"][0]["reason"]), (12, 7))
        self.assertIn("deauthentication", " ".join(f["text"] for f in r["findings"]))

    def test_windows_structure(self):
        self.assertEqual(ctypes.sizeof(winwlan.BssEntry), 360)
        self.assertEqual(ctypes.sizeof(winwlan.InterfaceInfo), 532)
        buf = ctypes.create_string_buffer(360 + len(BEACON_IES))
        e = winwlan.BssEntry.from_buffer(buf)
        e.ssid_len, e.rssi, e.freq_khz, e.ie_offset, e.ie_size = 3, -61, 2437000, 360, len(BEACON_IES)
        e.ssid[:3] = list(b"Lab")
        ctypes.memmove(ctypes.addressof(buf) + 360, BEACON_IES, len(BEACON_IES))
        r = winwlan.decode_entry(ctypes.addressof(buf))
        self.assertEqual((r["ssid"], r["dbm"], r["freq"], r["security"]), ("Lab", -61, 2437, "WPA3"))

    def test_localised_netsh_and_termux(self):
        german = ("SSID 1 : Heim\n    Authentifizierung : WPA2-Personal\n    BSSID 1 : aa:bb:cc:dd:ee:01\n"
                  "         Signal : 72%\n         Kanal : 11\n         Kanalauslastung : 40%\n")
        r = wifi.parse_netsh(german)
        self.assertEqual((r[0]["channel"], r[0]["signal_dbm"]), (11, -64))
        rows = wifi.parse_termux([{"SSID": "a", "BSSID": "b", "Frequency_mhz": 5180, "RSSI": -60}])
        self.assertEqual(rows[0]["channel"], 36)

class Platforms(unittest.TestCase):
    def test_ping_and_trace_parsing(self):
        self.assertEqual(perf.ping_time("Antwort von 1.1.1.1: Bytes=32 Zeit=14ms TTL=57"), 14.0)
        windows = ("Tracing route to 1.1.1.1\n  1    <1 ms     1 ms     1 ms  192.168.1.1\n"
                   "  2     *        *        *     Request timed out.\n  3    12 ms    11 ms    13 ms  1.1.1.1\n")
        rows = perf.parse_trace(windows)
        self.assertEqual([(r["hop"], r["address"]) for r in rows], [(1, "192.168.1.1"), (2, "*"), (3, "1.1.1.1")])
        self.assertEqual(rows[2]["ms"], 12.0)
        linux = perf.parse_trace(" 1  10.0.0.1  0.512 ms  0.4 ms  0.3 ms\n 2  * * *\n")
        self.assertEqual((linux[0]["ms"], linux[1]["replies"]), (0.4, 0))

    def test_trace_with_ping(self):
        replies = ["From 192.168.1.1 icmp_seq=1 Time to live exceeded",
                   "From 10.1.1.1: icmp_seq=1 Time to live exceeded",
                   "64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=9.5 ms"]
        with mock.patch.object(perf, "run", side_effect=[(1, replies[0]), (1, replies[1]), (0, replies[2])]):
            rows = perf._trace_with_ping("1.1.1.1", 30)
        self.assertEqual([r["address"] for r in rows], ["192.168.1.1", "10.1.1.1", "1.1.1.1"])

    def test_tcp_fallback(self):
        with socket.create_server(("127.0.0.1", 0)) as s:
            self.assertTrue(discovery.tcp_alive("127.0.0.1", (s.getsockname()[1],)))

    def test_reverse_dns_is_bounded_and_optional(self):
        release = threading.Event()
        started = threading.Event()

        def blocked_lookup(ip):
            started.set()
            release.wait(2)
            raise OSError("simulated slow resolver")

        with mock.patch.object(discovery.socket, "gethostbyaddr", side_effect=blocked_lookup) as lookup:
            results = [
                discovery.reverse_dns(f"192.0.2.{i}", timeout=0.02)
                for i in range(1, 6)
            ]
            self.assertEqual(results, [""] * 5)
            self.assertTrue(started.wait(1))
            self.assertEqual(lookup.call_count, 4)
            release.set()
            time.sleep(0.05)

    def test_interface_prefix_linux_reads_actual_prefix(self):
        output = "2: wlan0 inet 192.168.68.50/22 brd 192.168.71.255 scope global wlan0"
        with mock.patch.object(discovery, "IS_WINDOWS", False), \
             mock.patch.object(discovery, "run", return_value=(0, output)):
            self.assertEqual(discovery.interface_prefix("192.168.68.50"), 22)

    def test_interface_prefix_windows_reads_actual_prefix(self):
        with mock.patch.object(discovery, "IS_WINDOWS", True), \
             mock.patch.object(discovery, "run", return_value=(0, "22")):
            self.assertEqual(discovery.interface_prefix("192.168.68.50"), 22)

    def test_local_subnet_uses_detected_prefix(self):
        with mock.patch.object(discovery, "IS_ANDROID", False), \
             mock.patch.object(discovery, "route_ip", return_value="192.168.68.50"), \
             mock.patch.object(discovery, "interface_prefix", return_value=22):
            result = discovery.local_subnet()

        self.assertEqual(result["ip"], "192.168.68.50")
        self.assertEqual(result["subnet"], "192.168.68.0/22")
        self.assertEqual(result["subnet_note"], "")

    def test_local_subnet_does_not_guess_prefix(self):
        with mock.patch.object(discovery, "IS_ANDROID", False), \
             mock.patch.object(discovery, "route_ip", return_value="192.168.68.50"), \
             mock.patch.object(discovery, "interface_prefix", return_value=None):
            result = discovery.local_subnet()

        self.assertEqual(result["ip"], "192.168.68.50")
        self.assertIsNone(result["subnet"])
        self.assertIn("prefix could not be detected", result["subnet_note"])

    def test_android_subnet_requires_wifi_address(self):
        for wifi_ip in (None, ""):
            with self.subTest(wifi_ip=wifi_ip):
                with mock.patch.object(discovery, "IS_ANDROID", True), \
                     mock.patch.object(discovery, "android_wifi_ip", return_value=wifi_ip), \
                     mock.patch.object(discovery, "route_ip") as route_ip, \
                     mock.patch.object(discovery, "interface_prefix") as prefix:
                    result = discovery.local_subnet()

                self.assertIsNone(result["ip"])
                self.assertIsNone(result["subnet"])
                self.assertTrue(result["subnet_note"])
                route_ip.assert_not_called()
                prefix.assert_not_called()

    def test_receiver_start_stop_and_actual_port(self):
        r = perf.Receiver(port=0, lifetime=60, host="127.0.0.1")
        r.start()
        self.assertTrue(r.running())
        self.assertGreater(r.port, 0)
        with socket.create_connection(("127.0.0.1", r.port), timeout=2):
            pass
        r.stop()
        self.assertFalse(r.running())
        with socket.create_server(("127.0.0.1", r.port)):
            pass

    def test_receiver_bind_failure_leaves_no_live_thread(self):
        with socket.create_server(("127.0.0.1", 0)) as occupied:
            port = occupied.getsockname()[1]
            receiver = perf.Receiver(
                port=port, lifetime=60, host="127.0.0.1"
            )

            with self.assertRaisesRegex(ValueError, "Cannot listen"):
                receiver.start()

            self.assertFalse(receiver.running())
            self.assertIsNone(receiver.thread)
            self.assertIsNone(receiver.stop_event)

    def test_receiver_startup_timeout_cleans_up_thread(self):
        receiver = perf.Receiver(
            port=0, lifetime=60, host="127.0.0.1"
        )

        def delayed_server(*args, **kwargs):
            kwargs["stop"].wait(10)

        with mock.patch.object(
            perf, "serve_throughput", side_effect=delayed_server
        ):
            with self.assertRaisesRegex(ValueError, "Timed out"):
                receiver.start()

        self.assertFalse(receiver.running())
        self.assertIsNone(receiver.thread)
        self.assertIsNone(receiver.stop_event)

    def test_receiver_automatic_expiry_allows_restart(self):
        receiver = perf.Receiver(
            port=0, lifetime=0.1, host="127.0.0.1"
        )
        receiver.start()

        deadline = time.monotonic() + 3
        while receiver.running() and time.monotonic() < deadline:
            time.sleep(0.01)

        self.assertFalse(receiver.running())
        self.assertIsNone(receiver.thread)

        receiver.start()
        try:
            self.assertTrue(receiver.running())
        finally:
            receiver.stop()

        self.assertFalse(receiver.running())

    def test_receiver_repeated_stop_is_safe(self):
        receiver = perf.Receiver(
            port=0, lifetime=60, host="127.0.0.1"
        )

        receiver.stop()
        receiver.stop()

        receiver.start()
        receiver.stop()
        receiver.stop()

        self.assertFalse(receiver.running())

    def test_receiver_concurrent_starts_create_one_server(self):
        receiver = perf.Receiver(
            port=0, lifetime=60, host="127.0.0.1"
        )
        barrier = threading.Barrier(4)
        errors = []

        def start_receiver():
            try:
                barrier.wait(timeout=3)
                receiver.start()
            except Exception as exc:
                errors.append(exc)

        workers = [
            threading.Thread(target=start_receiver)
            for _ in range(3)
        ]

        for worker in workers:
            worker.start()

        barrier.wait(timeout=3)

        for worker in workers:
            worker.join(7)

        try:
            self.assertTrue(
                all(not worker.is_alive() for worker in workers)
            )
            self.assertEqual(errors, [])
            self.assertTrue(receiver.running())
            self.assertIsNotNone(receiver.thread)
        finally:
            receiver.stop()

        self.assertFalse(receiver.running())

    def test_receiver_rejects_clients_outside_allowed_subnet(self):
        stop = threading.Event()
        ready = threading.Event()
        ports = []
        errors = []

        def run_server():
            try:
                perf.serve_throughput(
                    port=0,
                    host="127.0.0.1",
                    ready=lambda p: (ports.append(p), ready.set()),
                    stop=stop,
                    allowed_network="192.0.2.0/24"
                )
            except (OSError, TypeError) as exc:
                errors.append(exc)
                ready.set()

        thread = threading.Thread(target=run_server, daemon=True)
        thread.start()
        client = None

        try:
            self.assertTrue(ready.wait(3))
            self.assertFalse(errors, errors)

            client = socket.create_connection(
                ("127.0.0.1", ports[0]), timeout=2
            )
            client.settimeout(2)

            self.assertEqual(client.recv(1), b"")
        finally:
            if client:
                client.close()
            stop.set()
            thread.join(3)

    def test_drain_byte_limit(self):
        sender, receiver = socket.socketpair()
        try:
            sender.sendall(b"x" * 10)
            sender.shutdown(socket.SHUT_WR)
            total, duration = perf._drain(receiver, max_bytes=4)
            self.assertEqual(total, 4)
            self.assertGreaterEqual(duration, 0)
        finally:
            sender.close()
            receiver.close()

    def test_upload_duration_limit(self):
        sender, receiver = socket.socketpair()
        try:
            with self.assertRaises(socket.timeout):
                perf._drain(receiver, max_bytes=100, max_seconds=0.05)
        finally:
            sender.close()
            receiver.close()

    def test_receiver_closes_active_client_on_stop(self):
        r = perf.Receiver(port=0, lifetime=60, host="127.0.0.1")
        r.start()
        client = socket.create_connection(("127.0.0.1", r.port), timeout=2)
        client.settimeout(2)
        try:
            client.sendall(b"N")
            time.sleep(0.1)
            r.stop()
            self.assertFalse(r.running())
            try:
                received = client.recv(1)
            except (ConnectionResetError, ConnectionAbortedError):
                received = b""
            self.assertEqual(received, b"")
        finally:
            client.close()
            r.stop()

        # A stopped receiver must be restartable without retaining old clients.
        r.start()
        try:
            self.assertTrue(r.running())
        finally:
            r.stop()
        self.assertFalse(r.running())

    def test_receiver_rejects_excess_clients(self):
        stop = threading.Event()
        ready = threading.Event()
        ports = []
        errors = []

        def run_server():
            try:
                perf.serve_throughput(
                    port=0, host="127.0.0.1",
                    ready=lambda p: (ports.append(p), ready.set()),
                    stop=stop, max_clients=1
                )
            except OSError as exc:
                errors.append(exc)
                ready.set()

        thread = threading.Thread(target=run_server, daemon=True)
        thread.start()
        first = second = None
        try:
            self.assertTrue(ready.wait(3))
            self.assertFalse(errors)
            first = socket.create_connection(("127.0.0.1", ports[0]), timeout=2)
            first.settimeout(2)
            first.sendall(b"N")
            time.sleep(0.1)
            second = socket.create_connection(("127.0.0.1", ports[0]), timeout=2)
            second.settimeout(2)
            self.assertEqual(second.recv(1), b"")
        finally:
            stop.set()
            thread.join(3)
            if first:
                first.close()
            if second:
                second.close()
        self.assertFalse(thread.is_alive())
    def test_internet_speed_against_local_server(self):
        class Fake(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def reply(self, body):
                self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
                self.wfile.write(body)
            def do_GET(self): self.reply(b"0" * int(self.path.split("=")[1]))
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"])); self.reply(b"")
        srv = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        r = perf.internet_speed(2, 3, f"http://127.0.0.1:{srv.server_address[1]}")
        srv.shutdown(); srv.server_close()
        self.assertEqual([x["MB"] for x in r["rows"]], [1.0, 1.0])

class Mobile(unittest.TestCase):
    CELLS = [{"type": "lte", "registered": False, "dbm": -110, "pci": 4},
             {"type": "lte", "registered": True, "dbm": -97, "rsrq": -11, "rssnr": 2147483647, "ci": 123, "tac": 7}]

    def test_cells(self):
        with mock.patch.object(mobile, "termux", return_value=self.CELLS), \
             mock.patch.object(mobile, "network_info", return_value={"operator": "Sample"}), \
             mock.patch.object(mobile, "location", return_value={"lat": 1.0, "lon": 2.0}):
            r = mobile.signal()
            point = mobile.coverage_sample()
        self.assertEqual((r["rows"][0]["serving"], r["rows"][0]["rsrp"], r["rows"][0]["sinr"]), ("yes", -97, None))
        self.assertEqual((point["cell_id"], point["rsrp"], point["lat"], point["operator"]), (123, -97, 1.0, "Sample"))

    def test_private_identifiers_are_dropped(self):
        secret = {"network_operator_name": "Op", "device_id": "350000000000000", "sim_subscriber_id": "470"}
        with mock.patch.object(mobile, "termux", return_value=secret):
            self.assertNotIn("350000000000000", json.dumps(mobile.network_info()))

    def test_termux_json_and_platform_guard(self):
        if not common.IS_ANDROID:
            self.assertRaises(ValueError, mobile.cells)
        with mock.patch.object(common, "IS_ANDROID", True), mock.patch.object(common.shutil, "which", return_value="x"), \
             mock.patch.object(common, "run", return_value=(0, '{"API_ERROR": "Location is off"}')):
            self.assertRaisesRegex(ValueError, "Location is off", common.termux, "termux-wifi-scaninfo")

    def test_usage(self):
        text = "Inter-|\n face |\n  eth0: 1000000 1 0 0 0 0 0 0 2000000 1 0 0 0 0 0 0\n"
        self.assertEqual(mobile.parse_proc_net_dev(text), {"eth0": (1000000, 2000000)})
        self.assertEqual(mobile.parse_adapter_stats('{"Name":"Wi-Fi","ReceivedBytes":5,"SentBytes":6}'),
                         {"Wi-Fi": (5, 6)})
        with mock.patch.object(mobile, "counters", side_effect=[{"eth0": (0, 1)}, {"eth0": (3_000_000, 1)}]), \
             mock.patch.object(mobile.time, "sleep"):
            r = mobile.usage(2, {"rows": [{"interface": "eth0", "received_MB": 1.0, "sent_MB": 0}]})
        self.assertEqual(r["rows"][0]["MB_since_last_run"], 2.0)

class Server(unittest.TestCase):
    def test_receiver_action_preserves_configured_bind_host(self):
        with tempfile.TemporaryDirectory() as d:
            receiver = perf.Receiver(
                port=0, lifetime=60, host="127.0.0.1"
            )
            try:
                acts = server.actions(
                    server.Store(os.path.join(d, "receiver.db")),
                    d,
                    receiver
                )

                detected = {
                    "ip": "192.168.68.105",
                    "subnet": "192.168.68.0/24",
                    "subnet_note": ""
                }

                with mock.patch.object(
                    server.discovery, "local_subnet",
                    return_value=detected
                ):
                    started = acts["receiver"]({"command": "start"})

                    self.assertTrue(started["running"])
                    self.assertEqual(receiver.host, "127.0.0.1")
                    self.assertEqual(started["ip"], "127.0.0.1")
                    self.assertGreater(started["port"], 0)

                    stopped = acts["receiver"]({"command": "stop"})
                    self.assertFalse(stopped["running"])
                    self.assertFalse(receiver.running())
            finally:
                receiver.stop()
    def test_new_actions(self):
        with tempfile.TemporaryDirectory() as d:
            srv = server.make_server(0, os.path.join(d, "t.db"))
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            url = f"http://127.0.0.1:{srv.server_address[1]}"
            def call(path, body=None):
                req = urllib.request.Request(url + path, None if body is None else json.dumps(body).encode(), {"X-NetLab": "1"})
                with urllib.request.urlopen(req, timeout=90) as r:
                    return r.read()
            self.assertIn(b"platform", call("/api/info"))
            self.assertIn(b"standalone", call("/manifest.json"))
            self.assertFalse(json.loads(call("/api/receiver", {}))["running"])
            call("/api/coverage", {"rows": [{"lat": 1, "lon": 2, "rsrp": -90}]})
            self.assertIn("lat,lon,rsrp", call("/api/export?kind=coverage").decode())
            self.assertEqual(len(json.loads(call("/api/history"))), 1)  # receiver status is not saved
            srv.shutdown(); srv.server_close()

class PlayStore(unittest.TestCase):
    def test_placeholder_message(self):
        stub = "Termux:API is not yet available on Google Play - see https://github.com/termux-play-store/termux-apps/issues/29"
        with mock.patch.object(common, "IS_ANDROID", True), mock.patch.object(common.shutil, "which", return_value="x"), \
             mock.patch.object(common, "run", return_value=(0, stub)):
            self.assertRaisesRegex(ValueError, "F-Droid", common.termux, "termux-wifi-scaninfo")

if __name__ == "__main__":
    unittest.main()
