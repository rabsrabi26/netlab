"""pcap / pcapng reader, protocol summary and findings. Live capture on Linux and Windows."""
import io, os, shutil, socket, struct, tempfile, time
from collections import Counter
from .common import run, finding, IS_WINDOWS, IS_ANDROID
from .wlanframes import WlanStats

def read_packets(f):
    """Yield (timestamp, linktype, bytes) from a pcap or pcapng stream."""
    magic = f.read(4)
    if magic == b"\x0a\x0d\x0d\x0a":
        yield from _pcapng(f, magic)
        return
    formats = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
               b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9)}
    if magic not in formats:
        raise ValueError("Not a pcap or pcapng file.")
    e, div = formats[magic]
    head = f.read(20)
    if len(head) < 20:
        raise ValueError("File is truncated.")
    link = struct.unpack(e + "I", head[16:])[0] & 0xFFFF
    while len(h := f.read(16)) == 16:
        sec, frac, caplen, _ = struct.unpack(e + "IIII", h)
        data = f.read(caplen)
        if len(data) < caplen:
            break
        yield sec + frac / div, link, data

def _pcapng(f, first):
    e, ifaces, btype = "<", [], first
    while len(btype) == 4:
        raw = f.read(4)
        if len(raw) < 4:
            break
        if btype == b"\x0a\x0d\x0d\x0a":
            bom = f.read(4)
            e = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            total = struct.unpack(e + "I", raw)[0]
            if total < 28:
                break
            f.read(total - 12); ifaces = []
        else:
            total = struct.unpack(e + "I", raw)[0]
            if total < 12:
                break
            body = f.read(total - 8)
            if len(body) < total - 8:
                break
            body = body[:-4]
            kind = struct.unpack(e + "I", btype)[0]
            if kind == 1 and len(body) >= 8:
                link = struct.unpack(e + "H", body[:2])[0]
                res, i = 1e-6, 8
                while i + 4 <= len(body):
                    code, n = struct.unpack(e + "HH", body[i:i + 4])
                    if code == 0: break
                    if code == 9 and n and i + 4 < len(body):
                        v = body[i + 4]
                        res = 2.0 ** -(v & 127) if v & 128 else 10.0 ** -v
                    i += 4 + (n + 3 & ~3)
                ifaces.append((link, res))
            elif kind == 3 and len(body) >= 4 and ifaces:  # simple packet block has no timestamp
                n = struct.unpack(e + "I", body[:4])[0]
                yield 0.0, ifaces[0][0], body[4:4 + n]
            elif kind == 6 and len(body) >= 20:
                iid, hi, lo, cap, _ = struct.unpack(e + "IIIII", body[:20])
                if iid < len(ifaces):
                    link, res = ifaces[iid]
                    yield ((hi << 32) | lo) * res, link, body[20:20 + cap]
        btype = f.read(4)

def mac(b): return ":".join(f"{x:02x}" for x in b)

class Analyzer:
    def __init__(self):
        self.count = self.bytes = self.bad = 0
        self.first = self.last = None
        self.protocols, self.talkers, self.flows, self.io = Counter(), Counter(), Counter(), Counter()
        self.arp, self.dhcp_servers, self.tcp_next = {}, set(), {}
        self.syn, self.synack = set(), set()
        self.events = Counter()
        self.wlan = WlanStats()

    def add(self, ts, link, d):
        self.count += 1
        self.bytes += len(d)
        if self.first is None: self.first = ts
        self.last = ts
        self.io[int(ts - self.first)] += len(d)
        try:
            self._link(link, d)
        except (struct.error, IndexError, ValueError, OSError):
            self.bad += 1

    def _link(self, link, d):
        if link == 1:
            etype, off = struct.unpack("!H", d[12:14])[0], 14
            while etype in (0x8100, 0x88A8):
                self.protocols["VLAN tag"] += 1
                etype, off = struct.unpack("!H", d[off + 2:off + 4])[0], off + 4
        elif link in (105, 127):
            self.protocols[self.wlan.add(d, radiotap=link == 127)] += 1
            return
        elif link in (0, 108):  # loopback capture: 4-byte address family
            etype, off = (0x86DD if d[4] >> 4 == 6 else 0x0800), 4
        elif link == 113: etype, off = struct.unpack("!H", d[14:16])[0], 16
        elif link == 276: etype, off = struct.unpack("!H", d[0:2])[0], 20
        elif link in (101, 228, 229, 12):
            etype, off = (0x86DD if d[0] >> 4 == 6 else 0x0800), 0
        else:
            self.protocols[f"Unsupported link type {link}"] += 1
            return
        p = d[off:]
        if etype == 0x0800: self._ipv4(p)
        elif etype == 0x86DD: self._ipv6(p)
        elif etype == 0x0806: self._arp(p)
        elif etype < 0x0600: self.protocols["802.3/LLC (e.g. STP)"] += 1
        else: self.protocols[{0x88CC: "LLDP", 0x888E: "802.1X"}.get(etype, f"EtherType 0x{etype:04x}")] += 1

    def _arp(self, p):
        self.protocols["ARP"] += 1
        sha, spa = mac(p[8:14]), socket.inet_ntoa(p[14:18])
        if spa != "0.0.0.0":
            self.arp.setdefault(spa, set()).add(sha)

    def _ipv4(self, p):
        ihl = (p[0] & 15) * 4
        total = struct.unpack("!H", p[2:4])[0] or len(p)
        src, dst = socket.inet_ntoa(p[12:16]), socket.inet_ntoa(p[16:20])
        if struct.unpack("!H", p[6:8])[0] & 0x1FFF:
            self.protocols["IPv4 fragment"] += 1
            return
        self._l4(p[9], src, dst, p[ihl:total], total)

    def _ipv6(self, p):
        plen, nxt = struct.unpack("!HB", p[4:7])
        src, dst = (socket.inet_ntop(socket.AF_INET6, p[i:i + 16]) for i in (8, 24))
        body = p[40:40 + plen]
        while nxt in (0, 43, 60):
            nxt, body = body[0], body[(body[1] + 1) * 8:]
        self._l4(nxt, src, dst, body, plen + 40)

    def _l4(self, proto, src, dst, s, size):
        self.talkers[src] += size
        if proto == 6: self._tcp(src, dst, s, size)
        elif proto == 17: self._udp(src, dst, s, size)
        elif proto in (1, 58):
            self.protocols["ICMP" if proto == 1 else "ICMPv6"] += 1
            if (proto == 1 and s[0] == 3) or (proto == 58 and s[0] == 1):
                self.events["unreachable"] += 1
        else:
            self.protocols[{2: "IGMP", 47: "GRE", 50: "ESP", 89: "OSPF", 112: "VRRP"}.get(proto, f"IP proto {proto}")] += 1

    def _tcp(self, src, dst, s, size):
        sp, dp, seq = struct.unpack("!HHI", s[:8])
        off, flags, window = (s[12] >> 4) * 4, s[13], struct.unpack("!H", s[14:16])[0]
        payload = max(0, len(s) - off)
        name = next((n for port, n in ((443, "HTTPS/TLS"), (80, "HTTP"), (22, "SSH"), (23, "Telnet"),
                     (21, "FTP"), (53, "DNS/TCP")) if port in (sp, dp)), "TCP other")
        self.protocols[name] += 1
        self.events["tcp"] += 1
        key = (src, sp, dst, dp)
        self.flows[f"{src}:{sp} > {dst}:{dp} TCP"] += size
        if flags & 4: self.events["rst"] += 1
        elif window == 0: self.events["zero_window"] += 1
        if flags & 2:
            (self.synack if flags & 16 else self.syn).add(key)
            self.tcp_next[key] = (seq + 1) & 0xFFFFFFFF
        elif payload > 1:  # 1-byte segments are often keep-alives
            end = (seq + payload) & 0xFFFFFFFF
            self.events["tcp_data"] += 1
            expected = self.tcp_next.get(key)
            if expected is not None and ((expected - end) & 0xFFFFFFFF) < 0x80000000:
                self.events["retrans"] += 1
            else:
                self.tcp_next[key] = end

    def _udp(self, src, dst, s, size):
        sp, dp = struct.unpack("!HH", s[:4])
        data = s[8:]
        self.flows[f"{src}:{sp} > {dst}:{dp} UDP"] += size
        ports = {sp, dp}
        if 53 in ports:
            self.protocols["DNS"] += 1
            if len(data) >= 4 and data[2] & 0x80:
                self.events["dns_replies"] += 1
                if data[3] & 15 == 3: self.events["nxdomain"] += 1
                elif data[3] & 15 == 2: self.events["servfail"] += 1
        elif ports & {67, 68}:
            self.protocols["DHCP"] += 1
            if sp == 67 and data[:1] == b"\x02":
                i = 240
                while i + 1 < len(data) and data[i] != 255:
                    if data[i] == 0: i += 1; continue
                    if data[i] == 54 and data[i + 1] == 4:
                        self.dhcp_servers.add(socket.inet_ntoa(data[i + 2:i + 6]))
                    i += 2 + data[i + 1]
        else:
            self.protocols[next((n for port, n in ((443, "QUIC"), (123, "NTP"), (161, "SNMP"), (5353, "mDNS"),
                                (1900, "SSDP")) if port in ports), "UDP other")] += 1

    def findings(self):
        e, out = self.events, self.wlan.findings()
        if e["tcp_data"]:
            pct = round(100 * e["retrans"] / e["tcp_data"], 2)
            if pct > 1:
                out.append(finding("bad" if pct > 5 else "warn",
                    f"{pct}% of TCP data segments look retransmitted or out of order. Check for loss, congestion or a bad link. (Duplicate capture points also cause this.)"))
        if e["rst"]:
            out.append(finding("info", f"{e['rst']} TCP resets. Many resets can mean closed ports, firewalls or app crashes."))
        if e["zero_window"]:
            out.append(finding("warn", f"{e['zero_window']} zero-window packets: a receiver could not keep up."))
        unanswered = [k for k in self.syn if (k[2], k[3], k[0], k[1]) not in self.synack]
        if unanswered:
            targets = sorted({f"{k[2]}:{k[3]}" for k in unanswered})[:5]
            out.append(finding("warn", f"{len(unanswered)} connection attempt(s) got no SYN-ACK in this capture, e.g. {', '.join(targets)}."))
        for ip, macs in self.arp.items():
            if len(macs) > 1:
                out.append(finding("bad", f"IP {ip} claimed by several MACs ({', '.join(sorted(macs))}): IP conflict, failover or ARP spoofing."))
        if len(self.dhcp_servers) > 1:
            out.append(finding("bad", f"Multiple DHCP servers: {', '.join(sorted(self.dhcp_servers))}. Check for a rogue server."))
        if e["servfail"] or e["nxdomain"]:
            out.append(finding("warn" if e["servfail"] else "info",
                f"DNS: {e['servfail']} server failures, {e['nxdomain']} 'name not found' out of {e['dns_replies']} replies."))
        if e["unreachable"]:
            out.append(finding("info", f"{e['unreachable']} ICMP destination-unreachable messages."))
        for n in ("Telnet", "FTP", "HTTP"):
            if self.protocols[n]:
                out.append(finding("warn", f"{n} traffic present ({self.protocols[n]} packets): unencrypted."))
        if self.bad:
            out.append(finding("info", f"{self.bad} packet(s) were truncated or malformed and only partly decoded."))
        return out or [finding("good", "No common problems detected by these checks.")]

    def result(self):
        if not self.count:
            raise ValueError("No packets found in the capture.")
        dur = max(self.last - self.first, 0)
        summary = {"packets": self.count, "bytes": self.bytes, "duration_s": round(dur, 3),
                   "avg_mbps": round(self.bytes * 8 / dur / 1e6, 6) if dur >= 1 else None}
        extra = self.wlan.tables() if self.wlan.frames else {}
        return {**extra, "summary": summary, "findings": self.findings(),
                "rows": [{"protocol": k, "packets": v} for k, v in self.protocols.most_common()],
                "talkers": [{"source": k, "bytes": v} for k, v in self.talkers.most_common(10)],
                "flows": [{"flow": k, "bytes": v} for k, v in self.flows.most_common(15)],
                "timeline": [{"second": s, "bytes": b} for s, b in sorted(self.io.items())[:3600]]}

def analyse_bytes(data):
    a = Analyzer()
    for pkt in read_packets(io.BytesIO(data)):
        a.add(*pkt)
    return a.result()

def _is_windows_admin():
    """Return whether this process has an elevated Windows token."""
    import ctypes
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def can_capture():
    """(possible, explanation) for live capture on this system."""
    if IS_ANDROID:
        return False, ("Android does not let ordinary apps capture packets. Record with the free PCAPdroid app, "
                       "then open the file in Packets.")
    if IS_WINDOWS:
        if not shutil.which("pktmon"):
            return False, (
                "The Windows pktmon tool was not found. Live capture is unavailable "
                "on this Windows installation."
            )
        if not _is_windows_admin():
            return False, (
                "Close NetLab, then right-click start-windows.bat and choose "
                "'Run as administrator' (or run it from an administrator terminal)."
            )
        return True, "Uses the pktmon tool built into Windows. The interface box is ignored."
    if not hasattr(socket, "AF_PACKET"):
        return False, "Live capture is not available on this system. Capture with Wireshark or tcpdump instead."
    if os.geteuid() != 0:
        return False, "Live capture needs root: sudo python3 run.py"
    return True, "Captures from the chosen interface, or all of them."

def capture_windows(seconds, save_to=None):
    temp_dir = None
    if not save_to:
        temp_dir = tempfile.mkdtemp(prefix="netlab-capture-")
        save_to = os.path.join(temp_dir, "capture.pcapng")

    base = os.path.splitext(save_to)[0]
    etl, out_file = base + ".etl", base + ".pcapng"

    try:
        code, out = run([
            "pktmon", "start", "--capture", "--comp", "nics",
            "--pkt-size", "0", "--file-name", etl
        ], 30)
        if code != 0:
            raise ValueError(
                "pktmon could not start: " + " ".join(out.split())[:300] +
                " If a capture is already running, stop it with: pktmon stop"
            )

        try:
            time.sleep(seconds)
        finally:
            run(["pktmon", "stop"], 60)

        code, out = run(["pktmon", "etl2pcap", etl, "--out", out_file], 120)
        if code != 0 or not os.path.exists(out_file):
            raise ValueError(
                "pktmon could not convert the capture: " +
                " ".join(out.split())[:300]
            )

        a = Analyzer()
        with open(out_file, "rb") as f:
            for pkt in read_packets(f):
                a.add(*pkt)

        return a.result(), out_file

    except Exception:
        if temp_dir:
            shutil.rmtree(temp_dir, ignore_errors=True)
        raise

    finally:
        try:
            os.remove(etl)
        except OSError:
            pass
def capture(interface, seconds=10, save_to=None, max_packets=200000):
    """Live capture. Returns (result, saved file or None)."""
    possible, why = can_capture()
    if not possible:
        raise ValueError(why)
    seconds = max(1, min(int(seconds), 60))
    if IS_WINDOWS:
        return capture_windows(seconds, save_to)
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    a, out = Analyzer(), None
    try:
        if interface:
            try:
                s.bind((interface, 0))
            except OSError:
                names = ", ".join(n for _, n in socket.if_nameindex())
                raise ValueError(f"No interface called {interface}. Available: {names}")
        s.settimeout(0.5)
        if save_to:
            out = open(save_to, "wb")
            out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
        wall, start = time.time(), time.monotonic()
        end = start + seconds
        while time.monotonic() < end and a.count < max_packets:
            try:
                data, info = s.recvfrom(65535)
            except socket.timeout:
                continue
            if info[0] == "lo" and info[2] == 4:  # loopback delivers each packet twice
                continue
            ts = wall + (time.monotonic() - start)  # immune to system clock steps
            a.add(ts, 1, data)
            if out:
                sec = int(ts)
                out.write(struct.pack("<IIII", sec, int((ts - sec) * 1e6), len(data), len(data)) + data)
    finally:
        s.close()
        if out:
            out.close()
    return a.result(), save_to
