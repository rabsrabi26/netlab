import json, re
from . import winwlan
from .common import run, finding, termux, IS_WINDOWS, IS_ANDROID

def freq_to_channel(f):
    if f == 2484: return 14
    if 2412 <= f <= 2472: return (f - 2407) // 5
    if 5955 <= f <= 7115: return (f - 5950) // 5
    if 5000 <= f < 5925: return (f - 5000) // 5
    return 0

def channel_to_freq(ch, band):
    if band == "2.4": return 2484 if ch == 14 else 2407 + 5 * ch
    return (5950 if band == "6" else 5000) + 5 * ch

def band_of(f):
    return "2.4" if f < 3000 else "5" if f < 5925 else "6"

def ap(ssid, bssid, freq, dbm, security, width=None, estimated=False):
    return {"ssid": ssid or "(hidden)", "bssid": bssid.lower(), "band": band_of(freq),
            "channel": freq_to_channel(freq), "freq_mhz": freq, "signal_dbm": round(dbm),
            "dbm_estimated": estimated, "width_mhz": width, "security": security or "Open"}

def parse_nmcli(text):
    rows = []
    for line in text.splitlines():
        p = [x.replace("\\:", ":").replace("\\\\", "\\") for x in re.split(r"(?<!\\):", line)]
        if len(p) < 5:
            continue
        ssid, bssid, freq, quality, sec = p[:5]
        try:
            rows.append(ap(ssid, bssid, int(freq.split()[0]), int(quality) / 2 - 100,
                           "" if sec in ("", "--") else sec, estimated=True))
        except (ValueError, IndexError):
            continue
    return rows

def parse_netsh(text):
    rows, ssid, auth, cur = [], "", "", None
    def flush():
        if cur and "q" in cur and "ch" in cur:
            ch = cur["ch"]
            band = cur.get("band") or ("2.4" if ch <= 14 else "5")
            rows.append(ap(ssid, cur["bssid"], channel_to_freq(ch, band), cur["q"] / 2 - 100,
                           "" if auth.lower() == "open" else auth, estimated=True))
    for line in text.splitlines():
        key, sep, val = line.partition(":")
        if not sep:
            continue
        key, val = key.strip(), val.strip()
        key = {"Canal": "Channel", "Kanal": "Channel", "Se\u00f1al": "Signal", "Sinal": "Signal"}.get(key, key)
        if cur is not None and "q" not in cur and re.fullmatch(r"\d{1,3}%", val):
            key = "Signal"  # the first percentage after a BSSID is its signal, in any language
        if re.fullmatch(r"SSID \d+", key):
            flush(); cur, ssid, auth = None, val, ""
        elif key == "Authentication":
            auth = val
        elif re.fullmatch(r"BSSID \d+", key):
            flush(); cur = {"bssid": val}
        elif cur is not None:
            if key == "Signal": cur["q"] = int(val.rstrip("%"))
            elif key == "Channel": cur["ch"] = int(val)
            elif key == "Band": cur["band"] = val.split()[0]
    flush()
    return rows

def parse_termux(data):
    if isinstance(data, str):
        data = json.loads(data)
    if isinstance(data, dict):
        raise ValueError(data.get("API_ERROR") or data.get("error") or "Termux:API returned an error.")
    rows = []
    for d in data:
        d = {k.lower(): v for k, v in d.items()}
        if not d.get("frequency_mhz"):
            continue
        width = re.search(r"\d+", str(d.get("channel_bandwidth_mhz", "")))
        rows.append(ap(d.get("ssid", ""), d.get("bssid", ""), int(d["frequency_mhz"]), d["rssi"],
                       d.get("capabilities") or "unknown", int(width.group()) if width else None))
    return rows

def windows_scan():
    try:
        return [ap(r["ssid"], r["bssid"], r["freq"], r["dbm"], r["security"], r["width"]) for r in winwlan.scan()]
    except PermissionError as e:
        raise ValueError(str(e))
    except (OSError, AttributeError):
        pass  # fall back to netsh
    code, out = run(["netsh", "wlan", "show", "networks", "mode=bssid"], 40)
    if code != 0:
        raise ValueError(f"Wi-Fi scan failed: {' '.join(out.split())[:300]} Check that Wi-Fi is on and that "
                         "Location services are enabled in Windows privacy settings.")
    return parse_netsh(out)

def raw_scan():
    if IS_ANDROID:
        rows = parse_termux(termux("termux-wifi-scaninfo"))
        if not rows:
            raise ValueError("Android returned no networks. Turn on Wi-Fi and Location, give Termux:API the "
                             "Location permission, wait 30 seconds and scan again.")
    elif IS_WINDOWS:
        rows = windows_scan()
    else:
        code, out = run(["nmcli", "-t", "-f", "SSID,BSSID,FREQ,SIGNAL,SECURITY", "device", "wifi", "list",
                         "--rescan", "yes"], 40)
        if code != 0:
            raise ValueError(f"Wi-Fi scan failed: {' '.join(out.split())[:300]} Linux needs NetworkManager (nmcli) "
                             "and Wi-Fi switched on.")
        rows = parse_nmcli(out)
    return sorted(rows, key=lambda r: -r["signal_dbm"])

CANDIDATES = {"2.4": [1, 6, 11], "5": [36, 40, 44, 48, 149, 153, 157, 161],
              "6": [5, 21, 37, 53, 69, 85]}

def channel_scores(rows, band):
    """Interference score per candidate 20 MHz channel: sum of neighbour power x spectral overlap.
    Simplified: wide channels are treated as centred on the primary channel."""
    out = []
    for ch in CANDIDATES[band]:
        f, score, n = channel_to_freq(ch, band), 0.0, 0
        for r in rows:
            if r["band"] != band:
                continue
            span = 25 if band == "2.4" else (20 + (r["width_mhz"] or 20)) / 2
            overlap = max(0.0, 1 - abs(f - r["freq_mhz"]) / span)
            if overlap:
                score += overlap * 10 ** ((r["signal_dbm"] + 100) / 10)
                n += 1
        out.append({"channel": ch, "overlapping_aps": n, "score": round(score, 1)})
    return out

def analyse(rows):
    out = [finding("info", f"{len(rows)} access point radio(s) visible.")]
    channels = {}
    for band in CANDIDATES:
        if any(r["band"] == band for r in rows):
            s = channel_scores(rows, band)
            channels[band] = s
            best = min(s, key=lambda c: (c["score"], c["overlapping_aps"]))
            out.append(finding("good", f"{band} GHz: least congested candidate is channel {best['channel']} "
                                       f"({best['overlapping_aps']} overlapping AP(s))."))
    for r in rows:
        sec = r["security"].upper()
        if sec == "OPEN" or (sec.startswith("[") and not re.search("WPA|RSN|WEP|SAE|EAP|OWE", sec)):
            out.append(finding("warn", f"'{r['ssid']}' ({r['bssid']}) is open (no password)."))
        elif "WEP" in sec:
            out.append(finding("bad", f"'{r['ssid']}' uses WEP, which is broken."))
    odd = sorted({r["channel"] for r in rows if r["band"] == "2.4" and r["channel"] not in (1, 6, 11)})
    if odd:
        out.append(finding("warn", f"2.4 GHz APs on overlapping channel(s) {odd}. Prefer 1, 6 or 11."))
    if any(r["dbm_estimated"] for r in rows):
        out.append(finding("info", "dBm values are estimated from the OS signal percentage. State this in research results."))
    return out, channels

def scan():
    rows = raw_scan()
    f, channels = analyse(rows)
    return {"rows": rows, "findings": f, "channels": channels}
