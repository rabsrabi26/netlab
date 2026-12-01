"""Minimal read-only SNMPv2c client (GET-NEXT walk)."""
import random, socket, time
from .common import finding
from .perf import check_host

def _len(n):
    if n < 128: return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b

def tlv(tag, val): return bytes([tag]) + _len(len(val)) + val
def enc_int(n): return tlv(2, n.to_bytes(n.bit_length() // 8 + 1, "big", signed=True))

def enc_oid(oid):
    p = [int(x) for x in oid.split(".")]
    out = bytearray()
    for n in [p[0] * 40 + p[1]] + p[2:]:
        chunk = [n & 127]
        while n := n >> 7:
            chunk.append(128 | (n & 127))
        out += bytes(reversed(chunk))
    return tlv(6, bytes(out))

def dec_oid(b):
    nums, n = [], 0
    for x in b:
        n = (n << 7) | (x & 127)
        if not x & 128:
            nums.append(n); n = 0
    first = min(nums[0] // 40, 2)
    return ".".join(map(str, [first, nums[0] - 40 * first] + nums[1:]))

def read_tlv(b, i):
    tag, n = b[i], b[i + 1]
    i += 2
    if n & 128:
        k = n & 127
        n = int.from_bytes(b[i:i + k], "big"); i += k
    if i + n > len(b):
        raise ValueError("Truncated SNMP packet.")
    return tag, b[i:i + n], i + n

def items(b):
    i = 0
    while i < len(b):
        tag, v, i = read_tlv(b, i)
        yield tag, v

def request(community, rid, oid):
    varbind = tlv(0x30, enc_oid(oid) + tlv(5, b""))
    pdu = tlv(0xA1, enc_int(rid) + enc_int(0) + enc_int(0) + tlv(0x30, varbind))
    return tlv(0x30, enc_int(1) + tlv(4, community.encode()) + pdu)

def parse_response(data):
    _, msg, _ = read_tlv(data, 0)
    pdu = list(items(msg))[2]
    if pdu[0] != 0xA2:
        raise ValueError("Not an SNMP response.")
    rid, err, _, binds = [v for _, v in items(pdu[1])]
    _, bind = next(items(binds))
    (_, oid), (tag, val) = list(items(bind))
    if tag == 2: value = int.from_bytes(val, "big", signed=True)
    elif tag in (0x41, 0x42, 0x43, 0x46): value = int.from_bytes(val, "big")
    elif tag == 4: value = val.decode("utf-8", "replace")
    elif tag == 6: value = dec_oid(val)
    elif tag in (0x80, 0x81, 0x82): value = None
    else: value = val.hex()
    return int.from_bytes(rid, "big", signed=True), int.from_bytes(err, "big"), dec_oid(oid), tag, value

class Client:
    def __init__(self, host, community, port=161):
        self.addr, self.community = (host, port), community
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(1.5)

    def next(self, oid):
        rid = random.randint(1, 2**30)
        for _ in range(3):
            self.sock.sendto(request(self.community, rid, oid), self.addr)
            try:
                while True:
                    got, err, noid, tag, value = parse_response(self.sock.recv(65535))
                    if got == rid:
                        if err: raise ValueError(f"SNMP error status {err}.")
                        return noid, tag, value
            except socket.timeout:
                continue
        raise ValueError("No SNMP reply. Check IP, community string, SNMP v2c enabled and UDP/161 allowed.")

    def walk(self, base, limit=1024):
        out, oid = {}, base
        while len(out) < limit:
            noid, tag, value = self.next(oid)
            if not noid.startswith(base + ".") or tag == 0x82 or noid == oid:
                break
            out[noid[len(base) + 1:]] = value
            oid = noid
        return out

IF = "1.3.6.1.2.1.2.2.1."
IFX = "1.3.6.1.2.1.31.1.1.1."
COLUMNS = {"name": IF + "2", "speed": IF + "5", "oper": IF + "8", "in32": IF + "10", "out32": IF + "16",
           "in_errors": IF + "14", "out_errors": IF + "20", "in64": IFX + "6", "out64": IFX + "10", "high": IFX + "15"}

def sample(c):
    return time.monotonic(), {k: c.walk(v) for k, v in COLUMNS.items()}

def rate(new, old, seconds, bits):
    return ((new - old) % (1 << bits)) * 8 / seconds

def build_rows(a, b, seconds):
    rows = []
    for i, name in b["name"].items():
        speed = b["high"].get(i, 0) * 1_000_000 or b["speed"].get(i, 0)
        r = {"if": i, "name": name, "status": {1: "up", 2: "down"}.get(b["oper"].get(i), "other"),
             "speed_mbps": round(speed / 1e6, 1)}
        for d in ("in", "out"):
            bits = 64 if i in a[d + "64"] and i in b[d + "64"] else 32
            key = f"{d}{bits}"
            bps = rate(b[key][i], a[key][i], seconds, bits) if i in a[key] and i in b[key] else 0
            r[d + "_mbps"] = round(bps / 1e6, 3)
            r[d + "_util_pct"] = round(100 * bps / speed, 2) if speed else None
            r[d + "_errors_total"] = b[d + "_errors"].get(i, 0)
            r[d + "_errors_new"] = (r[d + "_errors_total"] - a[d + "_errors"].get(i, 0)) % (1 << 32)
        rows.append(r)
    return rows

def poll(host, community, seconds=10, port=161):
    host, seconds = check_host(host), max(2, min(int(seconds), 120))
    c = Client(host, community, int(port))
    try:
        info = {}
        for key, oid in (("description", "1.3.6.1.2.1.1.1"), ("uptime_ticks", "1.3.6.1.2.1.1.3"), ("name", "1.3.6.1.2.1.1.5")):
            info[key] = next(iter(c.walk(oid).values()), "")
        t1, a = sample(c)
        time.sleep(seconds)
        t2, b = sample(c)
    finally:
        c.sock.close()
    rows = build_rows(a, b, t2 - t1)
    f = [finding("info", f"{info['name']}: {len(rows)} interface(s), {sum(r['status'] == 'up' for r in rows)} up.")]
    for r in rows:
        util = max(r["in_util_pct"] or 0, r["out_util_pct"] or 0)
        if util > 70:
            f.append(finding("warn", f"{r['name']} is {util}% utilised."))
        if r["in_errors_new"] or r["out_errors_new"]:
            f.append(finding("bad", f"{r['name']} errors increased during the poll. Check cable, optics, duplex."))
    return {"host": host, "device": info, "interval_s": round(t2 - t1, 1), "rows": rows, "findings": f}
