import csv, ipaddress, os, re, shutil, socket, threading
from concurrent.futures import ThreadPoolExecutor
from .common import run, finding, termux, IS_WINDOWS, IS_ANDROID

PORTS = {21: "ftp", 22: "ssh", 23: "telnet", 53: "dns", 80: "http", 139: "netbios",
         443: "https", 445: "smb", 515: "lpd", 554: "rtsp", 631: "ipp", 3389: "rdp",
         8080: "http-alt", 8291: "winbox", 9100: "printer"}
OUI_FILE = os.path.join(os.path.dirname(os.path.dirname(__file__)), "oui.csv")

def android_wifi_ip():
    """Wi-Fi address on Android: '' if Wi-Fi is not connected, None if Termux:API cannot tell."""
    try:
        info = termux("termux-wifi-connectioninfo", timeout=8)
    except ValueError:
        return None
    ip = info.get("ip") or ""
    return "" if ip == "0.0.0.0" or str(info.get("supplicant_state", "")).upper() != "COMPLETED" else ip

def route_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))  # sends nothing; picks the outgoing interface
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()

def interface_prefix(ip):
    """Return the actual IPv4 prefix length for an address, or None if unknown."""
    if not ip:
        return None

    try:
        address = str(ipaddress.IPv4Address(ip))
    except ipaddress.AddressValueError:
        return None

    if IS_WINDOWS:
        script = (
            "$ErrorActionPreference = 'Stop'; "
            f"(Get-NetIPAddress -AddressFamily IPv4 -IPAddress '{address}' "
            "-ErrorAction Stop | Select-Object -First 1 -ExpandProperty PrefixLength)"
        )
        code, output = run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            timeout=10
        )
        if code == 0:
            match = re.search(r"\b(\d{1,2})\b", output)
            if match:
                prefix = int(match.group(1))
                if 0 <= prefix <= 32:
                    return prefix
        return None

    code, output = run(["ip", "-o", "-4", "addr", "show"], timeout=8)
    if code != 0:
        return None

    for line in output.splitlines():
        match = re.search(r"\binet\s+(\d+(?:\.\d+){3})/(\d{1,2})\b", line)
        if match and match.group(1) == address:
            prefix = int(match.group(2))
            if 0 <= prefix <= 32:
                return prefix
    return None


def local_subnet():
    if IS_ANDROID:
        ip = android_wifi_ip()
        if ip is None:
            return {
                "ip": None,
                "subnet": None,
                "subnet_note": "Could not determine the Wi-Fi address. Check Termux:API permissions."
            }
        if not ip:
            return {
                "ip": None,
                "subnet": None,
                "subnet_note": "Connect to Wi-Fi before scanning your network."
            }
    else:
        ip = route_ip()

    if not ip:
        return {
            "ip": None,
            "subnet": None,
            "subnet_note": "No active IPv4 network address was detected."
        }

    prefix = interface_prefix(ip)
    if prefix is None:
        return {
            "ip": ip,
            "subnet": None,
            "subnet_note": "The network prefix could not be detected. Enter your subnet in CIDR notation."
        }

    network = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    return {"ip": ip, "subnet": str(network), "subnet_note": ""}

def ping_once(ip):
    cmd = ["ping", "-n", "1", "-w", "800", ip] if IS_WINDOWS else ["ping", "-c", "1", "-W", "1", ip]
    code, out = run(cmd, 5)
    # Windows can exit 0 for "unreachable", so require a TTL in the reply.
    return code == 0 and "ttl=" in out.lower()

def tcp_alive(ip, ports=(80, 443, 22, 445), timeout=0.4):
    """Finds hosts that ignore ping: an accepted or refused connection both prove a host is there."""
    for port in ports:
        try:
            with socket.create_connection((ip, port), timeout):
                return True
        except ConnectionRefusedError:
            return True
        except OSError:
            pass
    return False

def parse_arp(text):
    table = {}
    for line in text.splitlines():
        ip = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", line)
        mac = re.search(r"\b([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\b", line)
        if ip and mac:
            m = mac.group(1).lower().replace("-", ":")
            if m not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
                table[ip.group(1)] = m
    return table

def arp_table():
    if IS_WINDOWS:
        return parse_arp(run(["arp", "-a"])[1])
    try:
        with open("/proc/net/arp") as f:
            return parse_arp(f.read())
    except OSError:
        return parse_arp(run(["ip", "neigh"])[1])

def load_oui(path=OUI_FILE):
    """Optional vendor list: the IEEE 'oui.csv' file placed next to run.py."""
    try:
        with open(path, newline="", encoding="utf-8", errors="replace") as f:
            return {r["Assignment"].lower(): r["Organization Name"] for r in csv.DictReader(f)}
    except (OSError, KeyError):
        return {}

def vendor(mac, oui):
    if not mac:
        return ""
    if int(mac[:2], 16) & 2:
        return "Private/randomized MAC"
    return oui.get(mac.replace(":", "")[:6], "")

# Reverse DNS is optional enrichment; never let a slow resolver stall a scan.
_DNS_LOOKUP_TIMEOUT = 0.8
_DNS_LOOKUP_SLOTS = threading.BoundedSemaphore(4)


def reverse_dns(ip, timeout=_DNS_LOOKUP_TIMEOUT):
    if not _DNS_LOOKUP_SLOTS.acquire(blocking=False):
        return ""
    result, done = [], threading.Event()

    def lookup():
        try:
            result.append(socket.gethostbyaddr(ip)[0])
        except OSError:
            pass
        finally:
            _DNS_LOOKUP_SLOTS.release()
            done.set()

    try:
        threading.Thread(target=lookup, daemon=True).start()
    except RuntimeError:
        _DNS_LOOKUP_SLOTS.release()
        return ""
    done.wait(max(0, float(timeout)))
    return result[0] if result else ""


def port_open(ip, port, timeout=0.5):
    try:
        with socket.create_connection((ip, port), timeout):
            return True
    except OSError:
        return False

def scan(subnet, known=(), scan_ports=True):
    net = ipaddress.ip_network(subnet.strip(), strict=False)
    if net.version != 4 or not (net.is_private or net.is_loopback):
        raise ValueError("Only private IPv4 networks can be scanned.")
    if net.num_addresses > 1024:
        raise ValueError("Subnet too large. Use /22 or smaller.")
    if IS_ANDROID and android_wifi_ip() == "":
        raise ValueError("Wi-Fi is not connected. Join the network you want to scan; "
                         "scanning a mobile carrier's network is not supported.")
    hosts = [str(h) for h in net.hosts()]
    with ThreadPoolExecutor(64) as pool:
        alive = {h for h, ok in zip(hosts, pool.map(ping_once, hosts)) if ok}
        quiet = [h for h in hosts if h not in alive]
        by_tcp = {h for h, ok in zip(quiet, pool.map(tcp_alive, quiet)) if ok}
    arp = arp_table()
    found = sorted(alive | by_tcp | {i for i in arp if i in set(hosts)}, key=ipaddress.ip_address)
    oui = load_oui()

    def describe(ip):
        name = reverse_dns(ip)
        ports = [p for p in PORTS if port_open(ip, p)] if scan_ports else []
        mac = arp.get(ip, "")
        return {"ip": ip, "mac": mac, "vendor": vendor(mac, oui), "name": name,
                "found_by": "ping" if ip in alive else "TCP" if ip in by_tcp else "ARP only",
                "open_ports": ", ".join(f"{p}/{PORTS[p]}" for p in ports)}

    with ThreadPoolExecutor(16) as pool:
        rows = list(pool.map(describe, found))
    findings = analyse(rows, set(known))
    if not shutil.which("ping"):
        findings.insert(0, finding("warn", "The ping command is not installed. Only TCP and ARP were used, so some devices may be missing."))
    return {"subnet": str(net), "rows": rows, "findings": findings}

def analyse(rows, known):
    out = [finding("info", f"{len(rows)} device(s) found.")]
    if known:
        new = [r for r in rows if (r["mac"] or r["ip"]) not in known]
        for r in new:
            out.append(finding("warn", f"New since earlier scans: {r['ip']} {r['mac']}".strip()))
        if not new:
            out.append(finding("good", "No new devices compared with earlier scans."))
    for r in rows:
        if "23/telnet" in r["open_ports"]:
            out.append(finding("bad", f"{r['ip']} has Telnet open (unencrypted login). Use SSH."))
        if "21/ftp" in r["open_ports"]:
            out.append(finding("warn", f"{r['ip']} has FTP open (unencrypted)."))
    macs = {}
    for r in rows:
        if r["mac"]:
            macs.setdefault(r["mac"], []).append(r["ip"])
    for mac, ips in macs.items():
        if len(ips) > 1:
            out.append(finding("warn", f"MAC {mac} answers for {', '.join(ips)}. Could be a router, proxy ARP or ARP spoofing."))
    if rows and not any(r["mac"] for r in rows):
        out.append(finding("info", "No MAC addresses available (normal on Android, or for a remote subnet)."))
    return out
