"""802.11 frame statistics from monitor-mode captures (with or without radiotap headers)."""
import struct
from collections import Counter
from .common import finding
from .ieee80211 import describe

MGMT = {0: "Association request", 1: "Association response", 2: "Reassociation request",
        3: "Reassociation response", 4: "Probe request", 5: "Probe response", 8: "Beacon",
        10: "Disassociation", 11: "Authentication", 12: "Deauthentication", 13: "Action"}

def mac(b):
    return ":".join(f"{x:02x}" for x in b)

def parse_radiotap(d):
    """Returns (header length, signal dBm or None, frequency or None, flags)."""
    length = struct.unpack("<H", d[2:4])[0]
    words, i = [], 4
    while True:
        word = struct.unpack("<I", d[i:i + 4])[0]
        words.append(word); i += 4
        if not word & 0x80000000:
            break
    signal = freq = None
    flags = 0
    # (size, alignment) of fields 0..5: TSFT, flags, rate, channel, FHSS, antenna signal
    for bit, (size, align) in enumerate(((8, 8), (1, 1), (1, 1), (4, 2), (2, 2), (1, 1))):
        if words[0] & (1 << bit):
            i += -i % align
            if bit == 1: flags = d[i]
            elif bit == 3: freq = struct.unpack("<H", d[i:i + 2])[0]
            elif bit == 5: signal = struct.unpack("b", d[i:i + 1])[0]
            i += size
    if length < 8 or length > len(d):
        raise ValueError("bad radiotap header")
    return length, signal, freq, flags

class WlanStats:
    def __init__(self):
        self.frames = self.retries = self.bad_fcs = 0
        self.aps, self.senders, self.kinds, self.deauth = {}, Counter(), Counter(), Counter()

    def add(self, d, radiotap):
        signal = freq = None
        flags = 0
        if radiotap:
            length, signal, freq, flags = parse_radiotap(d)
            d = d[length:]
        if flags & 0x10:
            d = d[:-4]  # frame check sequence
        self.frames += 1
        if flags & 0x40:
            self.bad_fcs += 1
            return "802.11 damaged frame"
        kind, sub = (d[0] >> 2) & 3, d[0] >> 4
        if d[1] & 8:
            self.retries += 1
        sender = mac(d[10:16]) if len(d) >= 16 else None
        if sender:
            self.senders[sender] += 1
        name = MGMT.get(sub, "Management other") if kind == 0 else ("Control", "Data", "Extension")[kind - 1]
        if kind == 0 and sub in (10, 12) and len(d) >= 26:
            self.deauth[(sender, mac(d[4:10]), struct.unpack("<H", d[24:26])[0], name)] += 1
        if kind == 0 and sub in (5, 8) and len(d) >= 36:
            bssid = mac(d[16:22])
            info = describe(d[36:], struct.unpack("<H", d[34:36])[0])
            a = self.aps.setdefault(bssid, {"ssid": "", "bssid": bssid, "channel": None, "security": "",
                                            "width_mhz": 20, "beacons": 0, "signals": []})
            a.update(ssid=info["ssid"] or a["ssid"], security=info["security"], width_mhz=info["width_mhz"],
                     channel=info["channel"] or a["channel"] or self._channel(freq))
            a["beacons"] += sub == 8
            if signal is not None:
                a["signals"].append(signal)
        self.kinds[name] += 1
        return "802.11 " + name

    @staticmethod
    def _channel(f):
        if not f: return None
        if f == 2484: return 14
        return (f - 2407) // 5 if f < 3000 else (f - 5950) // 5 if f >= 5955 else (f - 5000) // 5

    def findings(self):
        if not self.frames:
            return []
        out = [finding("info", f"{self.frames} Wi-Fi frames from {len(self.aps)} access point(s).")]
        pct = round(100 * self.retries / self.frames, 1)
        out.append(finding("good" if pct < 10 else "warn" if pct < 25 else "bad",
                           f"{pct}% of frames were retries. High values suggest interference, weak signal or congestion."))
        total = sum(self.deauth.values())
        if total:
            out.append(finding("bad" if total > 50 else "warn" if total > 10 else "info",
                       f"{total} deauthentication or disassociation frames. A large burst can mean an attack "
                       "or an unstable access point."))
        if self.bad_fcs:
            out.append(finding("info", f"{self.bad_fcs} frames failed their checksum."))
        for a in self.aps.values():
            if a["security"] in ("Open", "WEP"):
                out.append(finding("warn", f"'{a['ssid'] or '(hidden)'}' ({a['bssid']}) uses {a['security']} security."))
        return out

    def tables(self):
        aps = [{"ssid": a["ssid"] or "(hidden)", "bssid": a["bssid"], "channel": a["channel"],
                "width_mhz": a["width_mhz"], "security": a["security"], "beacons": a["beacons"],
                "avg_signal_dbm": round(sum(a["signals"]) / len(a["signals"])) if a["signals"] else None}
               for a in self.aps.values()]
        return {"access_points": aps,
                "wifi_senders": [{"station": k, "frames": v} for k, v in self.senders.most_common(10)],
                "deauths": [{"from": s, "to": t, "reason": r, "type": n, "frames": c}
                            for (s, t, r, n), c in self.deauth.most_common(20)]}
