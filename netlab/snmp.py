"""Minimal read-only SNMP client (v2c and v3, GET-NEXT walk)."""
import hashlib, hmac, os, random, socket, time
from . import aes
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
    if not b:
        raise ValueError("Empty SNMP object identifier.")
    nums, n, pending = [], 0, False
    for x in b:
        pending = bool(x & 128)
        n = (n << 7) | (x & 127)
        if not pending:
            nums.append(n)
            n = 0
    if pending or not nums:
        raise ValueError("Malformed SNMP object identifier.")
    first = 0 if nums[0] < 40 else 1 if nums[0] < 80 else 2
    second = nums[0] - first * 40
    return ".".join(map(str, [first, second] + nums[1:]))

def read_tlv(b, i):
    if i < 0 or i + 2 > len(b):
        raise ValueError("Truncated SNMP packet.")
    tag, n = b[i], b[i + 1]
    i += 2
    if n & 128:
        k = n & 127
        if k == 0 or k > 4 or i + k > len(b):
            raise ValueError("Invalid SNMP length field.")
        n = int.from_bytes(b[i:i + k], "big")
        i += k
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

def parse_pdu(body):
    """Returns the request ID, error status and first variable binding."""
    fields = list(items(body))
    if len(fields) != 4 or [x[0] for x in fields[:3]] != [2, 2, 2] or fields[3][0] != 0x30:
        raise ValueError("Malformed SNMP protocol data unit.")
    if any(not value for _, value in fields[:3]):
        raise ValueError("SNMP protocol data unit contains an empty integer.")
    rid = int.from_bytes(fields[0][1], "big", signed=True)
    bindings = list(items(fields[3][1]))
    if not bindings or bindings[0][0] != 0x30:
        raise ValueError("SNMP response contains no variable binding.")
    pair = list(items(bindings[0][1]))
    if len(pair) != 2 or pair[0][0] != 6:
        raise ValueError("Malformed SNMP variable binding.")
    _, oid = pair[0]
    tag, val = pair[1]
    if tag == 2: value = int.from_bytes(val, "big", signed=True)
    elif tag in (0x41, 0x42, 0x43, 0x46): value = int.from_bytes(val, "big")
    elif tag == 4: value = val.decode("utf-8", "replace")
    elif tag == 6: value = dec_oid(val)
    elif tag in (0x80, 0x81, 0x82): value = None
    else: value = val.hex()
    return rid, int.from_bytes(fields[1][1], "big"), dec_oid(oid), tag, value

def _sequence(data, expected=0x30):
    tag, value, end = read_tlv(data, 0)
    if tag != expected or end != len(data):
        raise ValueError("Malformed SNMP message structure.")
    return value

def parse_response(data, expected_community=None):
    fields = list(items(_sequence(data)))
    if len(fields) != 3 or fields[0][0] != 2 or int.from_bytes(fields[0][1], "big", signed=True) != 1:
        raise ValueError("Malformed SNMPv2c message.")
    if fields[1][0] != 4 or fields[2][0] != 0xA2:
        raise ValueError("Not an SNMP response.")
    if expected_community is not None and fields[1][1] != expected_community.encode():
        raise ValueError("SNMP community string does not match.")
    return parse_pdu(fields[2][1])

def next_pdu(rid, oid):
    varbind = tlv(0x30, enc_oid(oid) + tlv(5, b""))
    return tlv(0xA1, enc_int(rid) + enc_int(0) + enc_int(0) + tlv(0x30, varbind))

NO_REPLY = "No SNMP reply. Check the IP address, that SNMP is enabled on the device and that UDP/161 is allowed."

class Client:
    def __init__(self, host, community, port=161):
        self.community = community
        family, _, _, _, address = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)[0]
        self.addr = address
        self.sock = socket.socket(family, socket.SOCK_DGRAM)
        self.sock.settimeout(1.5)
        try:
            # A connected UDP socket accepts datagrams only from this peer.
            self.sock.connect(self.addr)
        except OSError:
            self.sock.close()
            raise

    def exchange(self, packet):
        """Send to the configured peer and wait for one datagram; None on timeout."""
        try:
            self.sock.send(packet)
            return self.sock.recv(65535)
        except socket.timeout:
            return None
        except ConnectionError:  # Windows reports ICMP port unreachable this way
            raise ValueError("The device refused UDP/161: SNMP is not running there.")

    def next(self, oid):
        rid = random.randint(1, 2**30)
        for _ in range(3):
            data = self.exchange(request(self.community, rid, oid))
            if data:
                got, err, noid, tag, value = parse_response(data, self.community)
                if got == rid:
                    if err: raise ValueError(f"SNMP error status {err}.")
                    return noid, tag, value
        raise ValueError(NO_REPLY + " Also check the community string.")

    def walk(self, base, limit=1024):
        out, oid = {}, base
        while len(out) < limit:
            noid, tag, value = self.next(oid)
            if not noid.startswith(base + ".") or tag == 0x82 or noid == oid:
                break
            out[noid[len(base) + 1:]] = value
            oid = noid
        return out

# ---- SNMPv3 user security model (RFC 3414, 3826, 7860) ----
AUTH = {"MD5": (hashlib.md5, 12), "SHA": (hashlib.sha1, 12), "SHA256": (hashlib.sha256, 24)}
USM_REPORTS = {"1": "The device does not allow this security level for the user.",
               "3": "Unknown SNMPv3 user name.", "5": "Wrong authentication password or protocol.",
               "6": "Wrong privacy password or protocol (only AES-128 is supported)."}

def localized_key(password, engine_id, digest):
    pw = password.encode()
    big = (pw * (1048576 // len(pw) + 1))[:1048576]
    ku = digest(big).digest()
    return digest(ku + engine_id + ku).digest()

def _auth_value_offset(data):
    """Return the packet offset of the SNMPv3 USM authentication value."""
    tag, outer, end = read_tlv(data, 0)
    if tag != 0x30 or end != len(data):
        raise ValueError("Malformed SNMPv3 message.")

    offset = end - len(outer)

    # Skip version and message header.
    _, _, offset = read_tlv(data, offset)
    _, _, offset = read_tlv(data, offset)

    # Locate the security-parameters OCTET STRING.
    tag, security, offset = read_tlv(data, offset)
    if tag != 4:
        raise ValueError("Malformed SNMPv3 security parameters.")
    security_start = offset - len(security)

    # Unwrap the USM sequence.
    tag, usm, usm_end = read_tlv(security, 0)
    if tag != 0x30 or usm_end != len(security):
        raise ValueError("Malformed SNMPv3 security parameters.")
    usm_start = usm_end - len(usm)

    # The fifth USM field is the authentication value.
    cursor = 0
    for index in range(5):
        _, value, cursor = read_tlv(usm, cursor)
        if index == 4:
            return security_start + usm_start + cursor - len(value)

    raise ValueError("Missing SNMPv3 authentication field.")

class V3Client(Client):
    def __init__(self, host, user, auth_password="", priv_password="", auth_protocol="SHA", port=161):
        if not user:
            raise ValueError("Enter the SNMPv3 user name.")
        if auth_protocol not in AUTH:
            raise ValueError("Authentication protocol must be MD5, SHA or SHA256.")
        if priv_password and not auth_password:
            raise ValueError("Privacy needs an authentication password too.")
        for pw in (auth_password, priv_password):
            if pw and len(pw) < 8:
                raise ValueError("SNMPv3 passwords must have at least 8 characters.")
        super().__init__(host, "", port)
        self.user, self.auth_pw, self.priv_pw = user.encode(), auth_password, priv_password
        self.digest, self.mac_len = AUTH[auth_protocol]
        self.engine, self.boots, self.engine_time, self.synced = b"", 0, 0, time.monotonic()
        self.auth_key = self.priv_key = b""

    def build(self, rid, pdu, secure=True):
        auth = bool(secure and self.auth_pw)
        priv = bool(secure and self.priv_pw)
        flags = 4 | (1 if auth else 0) | (2 if priv else 0)
        now = self.engine_time + int(time.monotonic() - self.synced) if self.engine else 0
        scoped = tlv(0x30, tlv(4, self.engine) + tlv(4, b"") + pdu)
        salt = b""
        if priv:
            salt = os.urandom(8)
            iv = self.boots.to_bytes(4, "big") + now.to_bytes(4, "big") + salt
            scoped = tlv(4, aes.cfb(self.priv_key, iv, scoped))
        header = tlv(0x30, enc_int(rid) + enc_int(65507) + tlv(4, bytes([flags])) + enc_int(3))

        def message(mac):
            usm = tlv(0x30, tlv(4, self.engine) + enc_int(self.boots) + enc_int(now) +
                      tlv(4, self.user if secure else b"") + tlv(4, mac) + tlv(4, salt))
            return tlv(0x30, enc_int(3) + header + tlv(4, usm) + scoped)

        if not auth:
            return message(b"")
        zero = bytes(self.mac_len)
        return message(hmac.new(self.auth_key, message(zero), self.digest).digest()[:self.mac_len])

    def parse(self, data):
        parts = list(items(_sequence(data)))
        if len(parts) != 4 or parts[0][0] != 2 or int.from_bytes(parts[0][1], "big") != 3:
            raise ValueError("Malformed SNMPv3 message.")
        if parts[1][0] != 0x30 or parts[2][0] != 4:
            raise ValueError("Malformed SNMPv3 header or security parameters.")
        header = list(items(parts[1][1]))
        if len(header) != 4 or [x[0] for x in header] != [2, 2, 4, 2]:
            raise ValueError("Malformed SNMPv3 message header.")
        if (any(not header[i][1] for i in (0, 1, 3)) or len(header[2][1]) != 1
                or int.from_bytes(header[3][1], "big") != 3):
            raise ValueError("Invalid SNMPv3 message header fields.")
        self.last_msg_id = int.from_bytes(header[0][1], "big", signed=True)
        flags = header[2][1][0]
        if flags & ~0x07 or (flags & 2 and not flags & 1):
            raise ValueError("Invalid SNMPv3 security flags.")
        usm = list(items(_sequence(parts[2][1])))
        if len(usm) != 6 or [x[0] for x in usm] != [4, 2, 2, 4, 4, 4]:
            raise ValueError("Malformed SNMPv3 security parameters.")
        engine, boots, etime, user, mac, salt = [v for _, v in usm]
        if not boots or not etime or len(boots) > 4 or len(etime) > 4:
            raise ValueError("Invalid SNMPv3 engine time parameters.")
        boots, etime = int.from_bytes(boots, "big"), int.from_bytes(etime, "big")
        if flags & 1:
            if user != self.user:
                raise ValueError("SNMPv3 response user does not match the configured user.")
            if self.engine and engine != self.engine:
                raise ValueError("SNMPv3 response came from an unexpected authoritative engine.")
            if not self.auth_key or len(mac) != self.mac_len:
                raise ValueError("Bad SNMPv3 authentication field.")

            mac_offset = _auth_value_offset(data)
            authenticated = bytearray(data)
            authenticated[mac_offset:mac_offset + len(mac)] = bytes(len(mac))
            expected = hmac.new(self.auth_key, authenticated, self.digest).digest()
            if not hmac.compare_digest(expected[:self.mac_len], mac):
                raise ValueError("SNMPv3 reply failed authentication.")
        elif mac:
            raise ValueError("Unexpected SNMPv3 authentication parameters.")

        tag, scoped_data = parts[3]
        if flags & 2:
            if tag != 4 or not self.priv_key or len(salt) != 8:
                raise ValueError("Invalid SNMPv3 privacy parameters.")
            iv = boots.to_bytes(4, "big") + etime.to_bytes(4, "big") + salt
            scoped_data = aes.cfb(self.priv_key, iv, scoped_data, decrypt=True)
        elif tag != 0x30:
            raise ValueError("Invalid SNMPv3 scoped PDU.")
        scoped_body = _sequence(scoped_data) if flags & 2 else scoped_data
        scoped = list(items(scoped_body))
        if len(scoped) != 3 or scoped[0][0] != 4 or scoped[1][0] != 4:
            raise ValueError("Malformed SNMPv3 scoped PDU.")
        if engine and scoped[0][1] != engine:
            raise ValueError("SNMPv3 context engine does not match the authoritative engine.")
        pdu_tag, pdu = scoped[2]
        return engine, boots, etime, flags, pdu_tag, parse_pdu(pdu)

    def sync(self, engine, boots, etime):
        if engine != self.engine:
            self.engine = engine
            if self.auth_pw:
                self.auth_key = localized_key(self.auth_pw, engine, self.digest)
            if self.priv_pw:
                self.priv_key = localized_key(self.priv_pw, engine, self.digest)[:16]
        self.boots, self.engine_time, self.synced = boots, etime, time.monotonic()

    def next(self, oid):
        for _ in range(5):
            rid = random.randint(1, 2**30)
            discovering = not self.engine
            pdu = next_pdu(rid, oid)
            data = self.exchange(self.build(rid, pdu, secure=not discovering))
            if not data:
                continue
            engine, boots, etime, flags, tag, (got, err, noid, vtag, value) = self.parse(data)
            if got != rid or self.last_msg_id != rid:
                continue
            if tag == 0xA8:  # report
                code = noid.removeprefix("1.3.6.1.6.3.15.1.1.").split(".")[0]
                if discovering:
                    self.sync(engine, boots, etime)
                    continue
                if code == "2":  # authenticated time-window report
                    if self.auth_pw and not flags & 1:
                        raise ValueError("SNMPv3 time-window report was not authenticated.")
                    self.sync(engine, boots, etime)
                    continue
                raise ValueError(USM_REPORTS.get(code, f"SNMPv3 rejected the request ({noid})."))
            if tag != 0xA2:
                continue
            if self.auth_pw and not flags & 1:
                raise ValueError("SNMPv3 reply was not authenticated.")
            if self.priv_pw and not flags & 2:
                raise ValueError("SNMPv3 reply was not encrypted.")
            if err:
                raise ValueError(f"SNMP error status {err}.")
            return noid, vtag, value
        raise ValueError(NO_REPLY)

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

def poll(host, community="", seconds=10, port=161, version="2c", user="", auth_password="",
         priv_password="", auth_protocol="SHA"):
    host, seconds = check_host(host), max(2, min(int(seconds), 120))
    if version == "3":
        c = V3Client(host, user, auth_password, priv_password, auth_protocol, int(port))
    elif community:
        c = Client(host, community, int(port))
    else:
        raise ValueError("Enter the community string.")
    try:
        info = {}
        for key, oid in (("description", "1.3.6.1.2.1.1.1"), ("uptime_ticks", "1.3.6.1.2.1.1.3"), ("name", "1.3.6.1.2.1.1.5")):
            info[key] = next(iter(c.walk(oid).values()), "")
        names = c.walk(IFX + "1")  # short interface names, when the device has them
        t1, a = sample(c)
        time.sleep(seconds)
        t2, b = sample(c)
    finally:
        c.sock.close()
    b["name"] = {i: names.get(i) or n for i, n in b["name"].items()}
    rows = build_rows(a, b, t2 - t1)
    if not rows:
        raise ValueError("The device answered but exposed no interfaces. Check the SNMP view or access list.")
    f = [finding("info", f"{info['name']}: {len(rows)} interface(s), {sum(r['status'] == 'up' for r in rows)} up.")]
    for r in rows:
        util = max(r["in_util_pct"] or 0, r["out_util_pct"] or 0)
        if util > 70:
            f.append(finding("warn", f"{r['name']} is {util}% utilised."))
        if r["in_errors_new"] or r["out_errors_new"]:
            f.append(finding("bad", f"{r['name']} errors increased during the poll. Check cable, optics, duplex."))
    return {"host": host, "device": info, "interval_s": round(t2 - t1, 1), "rows": rows, "findings": f}
