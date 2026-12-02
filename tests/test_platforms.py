import ctypes, json, os, socket, struct, tempfile, threading, unittest, urllib.error, urllib.request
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

    def test_receiver_start_stop(self):
        r = perf.Receiver(port=0)
        r.start()
        self.assertTrue(r.running())
        r.stop()
        self.assertFalse(r.running())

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
