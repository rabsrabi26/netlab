"""Windows Wi-Fi scan through the native WLAN API: fresh results, real dBm, any display language."""
import ctypes as C
import time
from .ieee80211 import describe

class GUID(C.Structure):
    _fields_ = [("bytes", C.c_ubyte * 16)]

class InterfaceInfo(C.Structure):
    _fields_ = [("guid", GUID), ("description", C.c_uint16 * 256), ("state", C.c_int32)]

class BssEntry(C.Structure):  # WLAN_BSS_ENTRY; fixed-width types so the layout is checkable anywhere
    _fields_ = [("ssid_len", C.c_uint32), ("ssid", C.c_ubyte * 32), ("phy_id", C.c_uint32),
                ("bssid", C.c_ubyte * 6), ("bss_type", C.c_int32), ("phy_type", C.c_int32), ("rssi", C.c_int32),
                ("quality", C.c_uint32), ("in_reg_domain", C.c_ubyte), ("beacon_period", C.c_uint16),
                ("timestamp", C.c_uint64), ("host_timestamp", C.c_uint64), ("capability", C.c_uint16),
                ("freq_khz", C.c_uint32), ("rate_count", C.c_uint32), ("rates", C.c_uint16 * 126),
                ("ie_offset", C.c_uint32), ("ie_size", C.c_uint32)]

def decode_entry(address):
    e = BssEntry.from_address(address)
    ies = C.string_at(address + e.ie_offset, e.ie_size) if e.ie_size else b""
    info = describe(ies, e.capability)
    return {"ssid": bytes(e.ssid[:min(e.ssid_len, 32)]).decode("utf-8", "replace"),
            "bssid": ":".join(f"{b:02x}" for b in e.bssid), "freq": e.freq_khz // 1000, "dbm": e.rssi,
            "security": info["security"], "width": info["width_mhz"]}

def _check(code):
    if code == 5:
        raise PermissionError(
            "Windows denied access to WLAN information. Check Windows WLAN access "
            "policies and, when scanning, Settings > Privacy & security > Location, "
            "including 'Let desktop apps access your location'."
        )
    if code:
        error = OSError(f"Windows WLAN API error {code}")
        error.winerror = code
        raise error

def interfaces():
    """Return Windows WLAN interfaces without scanning or requesting scan results."""
    api = C.WinDLL("wlanapi")
    handle, version, void = C.c_void_p(), C.c_uint32(), C.c_void_p

    api.WlanOpenHandle.argtypes = [
        C.c_uint32, void, C.POINTER(C.c_uint32), C.POINTER(void)
    ]
    api.WlanOpenHandle.restype = C.c_uint32
    api.WlanCloseHandle.argtypes = [void, void]
    api.WlanCloseHandle.restype = C.c_uint32
    api.WlanEnumInterfaces.argtypes = [void, void, C.POINTER(void)]
    api.WlanEnumInterfaces.restype = C.c_uint32
    api.WlanFreeMemory.argtypes = [void]
    api.WlanFreeMemory.restype = None

    _check(api.WlanOpenHandle(2, None, C.byref(version), C.byref(handle)))
    try:
        plist = void()
        _check(api.WlanEnumInterfaces(handle, None, C.byref(plist)))
        if not plist.value:
            return []

        try:
            count = C.c_uint32.from_address(plist.value).value
            result = []
            for i in range(count):
                address = plist.value + 8 + i * C.sizeof(InterfaceInfo)
                info = InterfaceInfo.from_buffer_copy(
                    C.string_at(address, C.sizeof(InterfaceInfo))
                )
                result.append({"state": int(info.state)})
            return result
        finally:
            api.WlanFreeMemory(plist)
    finally:
        api.WlanCloseHandle(handle, None)


def scan(wait=4.0):
    api = C.WinDLL("wlanapi")
    handle, version, void = C.c_void_p(), C.c_uint32(), C.c_void_p
    api.WlanOpenHandle.argtypes = [C.c_uint32, void, C.POINTER(C.c_uint32), C.POINTER(void)]
    api.WlanCloseHandle.argtypes = [void, void]
    api.WlanEnumInterfaces.argtypes = [void, void, C.POINTER(void)]
    api.WlanScan.argtypes = [void, C.POINTER(GUID), void, void, void]
    api.WlanGetNetworkBssList.argtypes = [void, C.POINTER(GUID), void, C.c_int, C.c_int, void, C.POINTER(void)]
    api.WlanFreeMemory.argtypes = [void]
    api.WlanFreeMemory.restype = None
    _check(api.WlanOpenHandle(2, None, C.byref(version), C.byref(handle)))
    try:
        plist = void()
        _check(api.WlanEnumInterfaces(handle, None, C.byref(plist)))
        try:
            count = C.c_uint32.from_address(plist.value).value
            guids = [GUID.from_buffer_copy(C.string_at(plist.value + 8 + i * C.sizeof(InterfaceInfo), 16))
                     for i in range(count)]
        finally:
            api.WlanFreeMemory(plist)
        if not guids:
            raise ValueError("Windows reports no Wi-Fi adapter.")
        for g in guids:
            api.WlanScan(handle, C.byref(g), None, None, None)
        time.sleep(wait)
        found = []
        for g in guids:
            blist = void()
            _check(api.WlanGetNetworkBssList(handle, C.byref(g), None, 3, 0, None, C.byref(blist)))
            try:
                n = C.c_uint32.from_address(blist.value + 4).value
                found += [decode_entry(blist.value + 8 + i * C.sizeof(BssEntry)) for i in range(n)]
            finally:
                api.WlanFreeMemory(blist)
        return found
    finally:
        api.WlanCloseHandle(handle, None)
