"""Mobile (cellular) signal, location and data-usage measurements."""
import json, time
from . import common
from .common import run, termux, finding

UNKNOWN = (None, "", 2147483647, 9223372036854775807)

def pick(d, *names):
    return next((d[n] for n in names if d.get(n) not in UNKNOWN), None)

def cell_row(c):
    kind = str(c.get("type", "?")).lower()
    dbm = pick(c, "dbm")
    rsrp = pick(c, "rsrp", "ss_rsrp", "ssrsrp", "csi_rsrp")
    if rsrp is None and kind in ("lte", "nr"):
        rsrp = dbm  # Android's dBm value for LTE and 5G is the reference signal power
    return {"type": {"lte": "4G LTE", "nr": "5G NR", "wcdma": "3G", "gsm": "2G", "cdma": "CDMA"}.get(kind, kind),
            "serving": "yes" if c.get("registered") else "no", "dbm": dbm, "rsrp": rsrp,
            "rsrq": pick(c, "rsrq", "ss_rsrq", "ssrsrq", "csi_rsrq"),
            "sinr": pick(c, "rssnr", "sinr", "ss_sinr", "sssinr", "csi_sinr"),
            "level": pick(c, "level"), "cell_id": pick(c, "ci", "nci", "cid", "basestation"),
            "pci": pick(c, "pci", "psc"), "area_code": pick(c, "tac", "lac"),
            "mcc": pick(c, "mcc"), "mnc": pick(c, "mnc"),
            "band": ", ".join(map(str, c["bands"])) if isinstance(c.get("bands"), list) else pick(c, "band"),
            "timing_advance": pick(c, "timing_advance")}

def rate_signal(value, good, fair):
    return "good" if value >= good else "warn" if value >= fair else "bad"

def judge(rows):
    serving = [r for r in rows if r["serving"] == "yes"]
    if not serving:
        return [finding("bad", "No serving cell reported. Check that mobile service is available and that "
                               "Location is on.")]
    r, out = serving[0], []
    if r["rsrp"] is not None and r["type"] in ("4G LTE", "5G NR"):
        out.append(finding(rate_signal(r["rsrp"], -90, -105), f"{r['type']} signal power (RSRP) {r['rsrp']} dBm."))
    elif r["dbm"] is not None:
        out.append(finding(rate_signal(r["dbm"], -80, -95), f"{r['type']} signal {r['dbm']} dBm."))
    if r["rsrq"] is not None:
        out.append(finding(rate_signal(r["rsrq"], -10, -15), f"Signal quality (RSRQ) {r['rsrq']} dB."))
    if r["sinr"] is not None:
        out.append(finding(rate_signal(r["sinr"], 13, 0), f"Signal to noise (SINR) {r['sinr']} dB."))
    if r["rsrq"] is None and r["sinr"] is None:
        out.append(finding("info", "This phone or Termux:API version did not report RSRQ or SINR."))
    out.append(finding("info", f"{len(rows) - len(serving)} neighbouring cell(s) visible."))
    return out

def network_info():
    try:
        d = termux("termux-telephony-deviceinfo", timeout=15)
    except ValueError:
        return {}
    # Deliberately keep only non-identifying fields (never IMEI, SIM serial or subscriber ID).
    return {"operator": d.get("network_operator_name") or "", "network_type": d.get("network_type") or "",
            "roaming": d.get("network_roaming"), "data_state": d.get("data_state") or ""}

def cells():
    data = termux("termux-telephony-cellinfo")
    if not isinstance(data, list):
        raise ValueError("Unexpected answer from termux-telephony-cellinfo.")
    return sorted((cell_row(c) for c in data), key=lambda r: r["serving"] != "yes")

def signal():
    rows = cells()
    info = network_info()
    return {**info, "rows": rows, "findings": judge(rows)}

def location(provider="gps"):
    provider = provider if provider in ("gps", "network") else "gps"
    d = termux("termux-location", "-p", provider, "-r", "once", timeout=45)
    if d.get("latitude") is None:
        raise ValueError("No location fix. Go outdoors, or choose the network location source.")
    return {"lat": d["latitude"], "lon": d["longitude"], "accuracy_m": round(d.get("accuracy") or 0, 1),
            "speed_mps": round(d.get("speed") or 0, 1)}

def coverage_sample(provider="gps"):
    """One point of a coverage walk: where we are and what the serving cell looks like."""
    where = location(provider)
    rows = cells()
    r = next((r for r in rows if r["serving"] == "yes"), None)
    info = network_info()
    keys = ("type", "dbm", "rsrp", "rsrq", "sinr", "cell_id", "pci", "area_code")
    return {"time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **where, **{k: r[k] if r else None for k in keys},
            "operator": info.get("operator", "")}

# ---- Data usage ----
def parse_proc_net_dev(text):
    out = {}
    for line in text.splitlines():
        name, sep, rest = line.partition(":")
        f = rest.split()
        if sep and len(f) >= 9:
            out[name.strip()] = (int(f[0]), int(f[8]))
    return out

def parse_adapter_stats(text):
    data = json.loads(text.lstrip("﻿").strip() or "[]")
    data = data if isinstance(data, list) else [data]
    return {d["Name"]: (int(d["ReceivedBytes"]), int(d["SentBytes"])) for d in data}

def counters():
    """Bytes received and sent per interface since start-up."""
    if common.IS_WINDOWS:
        code, out = run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                         "[Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-NetAdapterStatistics | "
                         "Select-Object Name,ReceivedBytes,SentBytes | ConvertTo-Json -Compress"], 40)
        if code != 0:
            raise ValueError("Windows did not return adapter statistics: " + " ".join(out.split())[:200])
        # PowerShell writes UTF-8 here; undo the console code page decoding.
        try:
            out = out.encode("oem").decode("utf-8")
        except (UnicodeError, LookupError):
            pass
        return parse_adapter_stats(out)
    try:
        with open("/proc/net/dev") as f:
            return parse_proc_net_dev(f.read())
    except OSError:
        raise ValueError("Android blocks apps from reading traffic counters without root. Use Android Settings > "
                         "Network > Data usage for totals, or PCAPdroid plus the Packets page for per-destination detail.")

def usage(seconds=10, previous=None):
    seconds = max(2, min(int(seconds), 60))
    first, t = counters(), time.monotonic()
    time.sleep(seconds)
    second, dt = counters(), max(time.monotonic() - t, 0.001)  # coarse Windows clocks
    before = {r["interface"]: r for r in (previous or {}).get("rows", [])}
    rows = []
    for name, (rx, tx) in second.items():
        if name == "lo" or not (rx or tx):
            continue
        a = first.get(name, (rx, tx))
        row = {"interface": name, "received_MB": round(rx / 1e6, 2), "sent_MB": round(tx / 1e6, 2),
               "down_Mbps": round(max(rx - a[0], 0) * 8 / dt / 1e6, 3),
               "up_Mbps": round(max(tx - a[1], 0) * 8 / dt / 1e6, 3)}
        old = before.get(name)
        delta = row["received_MB"] + row["sent_MB"] - old["received_MB"] - old["sent_MB"] if old else None
        # A negative difference means the counters restarted (reboot or reconnect).
        row["MB_since_last_run"] = round(delta, 2) if delta is not None and delta >= 0 else None
        rows.append(row)
    rows.sort(key=lambda r: -(r["received_MB"] + r["sent_MB"]))
    if not rows:
        raise ValueError("No active network interfaces reported any traffic.")
    total = round(sum(r["received_MB"] + r["sent_MB"] for r in rows), 1)
    f = [finding("info", f"{total} MB counted across interfaces since they started. Virtual adapters can count "
                         "the same traffic twice.")]
    since = [r for r in rows if r["MB_since_last_run"] is not None]
    if since:
        f.append(finding("info", "Since the previous saved run: " + ", ".join(
            f"{r['interface']} {r['MB_since_last_run']} MB" for r in since[:4]) + "."))
    return {"rows": rows, "interval_s": round(dt, 1), "findings": f}
