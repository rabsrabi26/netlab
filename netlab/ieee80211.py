"""Parsing of 802.11 information elements, shared by Windows scans and capture analysis."""

def elements(data):
    i = 0
    while i + 2 <= len(data):
        n = data[i + 1]
        if i + 2 + n > len(data):
            return
        yield data[i], data[i + 2:i + 2 + n]
        i += 2 + n

def _akms(rsn):
    pairwise = int.from_bytes(rsn[6:8], "little")
    i = 8 + 4 * pairwise
    count = int.from_bytes(rsn[i:i + 2], "little")
    return {rsn[j + 3] for j in range(i + 2, min(i + 2 + 4 * count, len(rsn) - 3), 4)}

def describe(ies, capability=0):
    """Returns ssid, channel (or None), width_mhz and security from beacon elements."""
    ssid, channel, width, rsn, wpa = "", None, 20, None, False
    for eid, body in elements(ies):
        if eid == 0:
            ssid = body.rstrip(b"\0").decode("utf-8", "replace")
        elif eid == 3 and body:
            channel = body[0]
        elif eid == 48:
            rsn = _akms(body)
        elif eid == 61 and len(body) >= 2:
            channel = channel or body[0]
            if body[1] & 3 in (1, 3):
                width = max(width, 40)
        elif eid == 192 and len(body) >= 3 and body[0] >= 1:
            width = 160 if body[0] > 1 or (body[2] and abs(body[2] - body[1]) == 8) else 80
        elif eid == 221 and body[:4] == b"\x00\x50\xf2\x01":
            wpa = True
    if rsn is not None:
        if rsn & {8, 9, 24, 25}:
            security = "WPA2/WPA3" if rsn & {2, 4, 6} else "WPA3"
        elif rsn & {12, 13}:
            security = "WPA3-Enterprise"
        elif rsn & {1, 3, 5}:
            security = "WPA2-Enterprise"
        elif 18 in rsn:
            security = "OWE"
        else:
            security = "WPA2"
    elif wpa:
        security = "WPA"
    else:
        security = "WEP" if capability & 0x10 else "Open"
    return {"ssid": ssid, "channel": channel, "width_mhz": width, "security": security}
