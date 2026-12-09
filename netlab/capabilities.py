"""Lightweight, on-request detection of NetLab capabilities."""

import os
import shutil
import socket

from . import common, discovery, pcap, winwlan


STATUSES = {
    "available",
    "permission_required",
    "limited",
    "unsupported",
    "unavailable",
}


def _record(capability_id, name, status, reason="", requirements=None,
            limitations=None):
    if status not in STATUSES:
        raise ValueError(f"Invalid capability status: {status}")

    return {
        "id": capability_id,
        "name": name,
        "status": status,
        "platform": common.PLATFORM,
        "available": status == "available",
        "reason": reason,
        "requirements": requirements or [],
        "limitations": limitations or [],
    }


def _command(name):
    return shutil.which(name) is not None


def _route_ip():
    try:
        return discovery.route_ip()
    except Exception:
        return None


def _windows_wifi_capability():
    """Assess WLAN adapter/API availability without initiating a Wi-Fi scan."""
    try:
        adapters = winwlan.interfaces()
    except PermissionError as exc:
        return (
            "permission_required",
            str(exc),
            ["Windows WLAN access permission"]
        )
    except OSError as exc:
        code = getattr(exc, "winerror", None)
        if code == 50:
            return (
                "unsupported",
                "The Windows WLAN API is not supported on this device.",
                ["A Windows WLAN-compatible adapter"]
            )
        if code in (126, 127):
            return (
                "unsupported",
                "The Windows WLAN API is not available on this system.",
                ["Windows WLAN API"]
            )
        if code == 1062:
            return (
                "unavailable",
                "The WLAN AutoConfig service is not running. Start the WLAN AutoConfig service and try again.",
                ["WLAN AutoConfig service"]
            )
        return (
            "unavailable",
            f"Could not enumerate Windows WLAN interfaces: {exc}",
            ["Working Windows WLAN service and adapter"]
        )

    if not adapters:
        return (
            "unsupported",
            "Windows reported no Wi-Fi adapter.",
            ["A compatible Wi-Fi adapter"]
        )

    return (
        "limited",
        "A Windows Wi-Fi adapter is present. Scan permissions and radio state are checked when Wi-Fi scanning is used.",
        ["Wi-Fi and Windows Location permissions, when required"]
    )


def detect():
    """Return lightweight capability information for this device.

    Does not perform network scans, packet captures, or timed measurements.
    Operation-time checks remain authoritative.
    """
    rows = []

    # Network route and discovery.
    ip = _route_ip()

    rows.append(_record(
        "network.route",
        "Outgoing IPv4 route detection",
        "available" if ip else "unavailable",
        "An outgoing IPv4 route was detected." if ip else
        "No outgoing IPv4 route was detected."
    ))

    rows.append(_record(
        "network.discovery",
        "Private network discovery",
        "available" if ip else "unavailable",
        "A local IPv4 route is available." if ip else
        "Connect to a network before discovering devices.",
        limitations=["Only private IPv4 subnets are supported."]
    ))

    # Ping and traceroute.
    has_ping = _command("ping")

    rows.append(_record(
        "network.ping",
        "ICMP ping",
        "available" if has_ping else "unsupported",
        "The ping command is installed." if has_ping else
        "The ping command was not found. TCP latency testing may still work."
    ))

    if common.IS_WINDOWS:
        has_trace = _command("tracert")
        trace_status = "available" if has_trace else "unavailable"
        trace_reason = (
            "Windows tracert is available." if has_trace else
            "Windows tracert was not found."
        )
    elif _command("traceroute"):
        trace_status = "available"
        trace_reason = "The traceroute command is installed."
    elif has_ping:
        trace_status = "limited"
        trace_reason = "Traceroute uses a ping-based TTL fallback."
    else:
        trace_status = "unsupported"
        trace_reason = "Neither traceroute nor ping is available."

    rows.append(_record(
        "network.traceroute",
        "Traceroute",
        trace_status,
        trace_reason
    ))

    # Network traffic counters.
    if common.IS_WINDOWS:
        counter_status = (
            "limited" if _command("powershell") else "unavailable"
        )
        counter_reason = (
            "PowerShell is available, but adapter counter access "
            "is verified when the feature is used."
            if counter_status == "limited" else
            "PowerShell was not found."
        )
    elif os.access("/proc/net/dev", os.R_OK):
        counter_status = "available"
        counter_reason = "The network interface counters file is readable."
    else:
        counter_status = "unavailable"
        counter_reason = "The network interface counters file is unavailable or unreadable."

    rows.append(_record(
        "network.counters",
        "Network traffic counters",
        counter_status,
        counter_reason
    ))

    # Wi-Fi scanning: prerequisites only, no scan.
    if common.IS_ANDROID:
        has_wifi = _command("termux-wifi-scaninfo")
        wifi_status = "limited" if has_wifi else "unavailable"
        wifi_reason = (
            "Termux:API Wi-Fi scanning command is installed. "
            "Adapter state and Android permissions are checked when scanning."
            if has_wifi else
            "Install Termux:API and its termux-wifi-scaninfo command."
        )
        wifi_requirements = ["Termux:API", "Wi-Fi and Location permissions"]
    elif common.IS_WINDOWS:
        wifi_status, wifi_reason, wifi_requirements = _windows_wifi_capability()
    elif _command("nmcli"):
        wifi_status = "limited"
        wifi_reason = (
            "NetworkManager's nmcli command is installed. Adapter state "
            "and permissions are checked when scanning."
        )
        wifi_requirements = ["NetworkManager", "A compatible Wi-Fi adapter"]
    else:
        wifi_status = "unavailable"
        wifi_reason = "NetworkManager's nmcli command was not found."
        wifi_requirements = ["NetworkManager", "nmcli"]

    rows.append(_record(
        "wifi.scan",
        "Wi-Fi scanning",
        wifi_status,
        wifi_reason,
        requirements=wifi_requirements
    ))

    # Android cellular capabilities.
    if common.IS_ANDROID:
        cellular_checks = [
            (
                "cellular.signal",
                "Cellular signal and serving-cell information",
                "termux-telephony-cellinfo",
                "Termux:API cell information command is installed."
            ),
            (
                "cellular.network",
                "Mobile network information",
                "termux-telephony-deviceinfo",
                "Termux:API device information command is installed."
            ),
            (
                "cellular.location",
                "Location for coverage sampling",
                "termux-location",
                "Termux:API location command is installed."
            ),
        ]

        for capability_id, name, command, reason in cellular_checks:
            present = _command(command)
            rows.append(_record(
                capability_id,
                name,
                "limited" if present else "unavailable",
                reason if present else
                f"The {command} command was not found. Install Termux:API.",
                requirements=["Termux:API", "Relevant Android permissions"]
            ))
    else:
        for capability_id, name in (
            ("cellular.signal", "Cellular signal and serving-cell information"),
            ("cellular.network", "Mobile network information"),
            ("cellular.location", "Location for coverage sampling"),
        ):
            rows.append(_record(
                capability_id,
                name,
                "unsupported",
                "This capability currently requires the Android Termux integration."
            ))

    # Live packet capture.
    try:
        possible, why = pcap.can_capture()

        if possible:
            capture_status = "available"
            capture_requirements = []
        elif common.IS_ANDROID:
            capture_status = "unsupported"
            capture_requirements = []
        elif common.IS_WINDOWS and not _command("pktmon"):
            capture_status = "unsupported"
            capture_requirements = []
        elif common.IS_WINDOWS:
            capture_status = "permission_required"
            capture_requirements = ["Administrator privileges"]
        elif hasattr(socket, "AF_PACKET"):
            capture_status = "permission_required"
            capture_requirements = ["Root privileges"]
        else:
            capture_status = "unsupported"
            capture_requirements = []

    except Exception as exc:
        capture_status = "unavailable"
        why = f"Could not check live capture support: {exc}"
        capture_requirements = []

    rows.append(_record(
        "capture.live",
        "Live packet capture",
        capture_status,
        why,
        requirements=capture_requirements
    ))

    # Offline packet analysis does not require live capture.
    rows.append(_record(
        "capture.offline",
        "Offline PCAP and PCAPNG analysis",
        "available",
        "Offline packet-file analysis is supported by NetLab."
    ))

    # Socket and resolver primitives used by tools with protocol fallbacks.
    sockets_available = hasattr(socket, "AF_INET")
    tcp_available = sockets_available and hasattr(socket, "SOCK_STREAM")
    udp_available = sockets_available and hasattr(socket, "SOCK_DGRAM")

    rows.append(_record(
        "network.tcp",
        "TCP sockets",
        "available" if tcp_available else "unsupported",
        "TCP sockets are supported by this Python runtime."
        if tcp_available else
        "TCP sockets are unavailable in this Python runtime."
    ))

    rows.append(_record(
        "network.udp",
        "UDP sockets",
        "available" if udp_available else "unsupported",
        "UDP sockets are supported by this Python runtime."
        if udp_available else
        "UDP sockets are unavailable in this Python runtime."
    ))

    rows.append(_record(
        "network.dns",
        "System DNS resolver",
        "available" if callable(getattr(socket, "getaddrinfo", None)) else "unsupported",
        "The system resolver interface is available; actual lookups are checked when used."
        if callable(getattr(socket, "getaddrinfo", None)) else
        "The system resolver interface is unavailable in this Python runtime."
    ))

    rows.append(_record(
        "snmp.poll",
        "SNMP polling",
        "available" if sockets_available else "unsupported",
        "IPv4 UDP sockets are supported by this Python runtime."
        if sockets_available else
        "IPv4 sockets are unavailable in this Python runtime.",
        limitations=["A reachable SNMP agent and valid credentials are required."]
    ))

    rows.append(_record(
        "performance.throughput",
        "Network throughput testing",
        "available" if sockets_available else "unsupported",
        "TCP socket-based throughput testing is supported."
        if sockets_available else
        "IPv4 sockets are unavailable in this Python runtime.",
        limitations=["A reachable NetLab test receiver is required."]
    ))

    return {
        "platform": common.PLATFORM,
        "capabilities": rows,
    }
