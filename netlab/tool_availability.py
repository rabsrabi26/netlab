"""Map detected device capabilities to the tools exposed by the NetLab UI.

This module is deliberately side-effect free: it consumes capability data and
never probes the network or changes device configuration.
"""

TOOL_DEFINITIONS = (
    {"id": "overview", "name": "Overview"},
    {"id": "discovery", "name": "Devices", "requires": ("network.discovery",)},
    {"id": "latency", "name": "Latency", "any_of": (("network.ping", "network.tcp"),)},
    {"id": "dns", "name": "DNS", "requires": ("network.dns",)},
    {"id": "traceroute", "name": "Traceroute", "requires": ("network.traceroute",)},
    {"id": "throughput", "name": "Speed", "requires": ("network.tcp",)},
    {"id": "snmp", "name": "SNMP", "requires": ("network.udp",)},
    {"id": "pcap", "name": "Packets", "requires": ("capture.offline",)},
    {"id": "capture", "name": "Capture", "requires": ("capture.live",)},
    {"id": "wifi", "name": "Wi-Fi", "requires": ("wifi.scan",)},
    # Heatmaps also accept manually entered signal measurements.
    {"id": "survey", "name": "Heatmap", "optional": ("wifi.scan",),
     "fallback_reason": "Wi-Fi scanning may be unavailable; manual signal entry remains possible."},
    {"id": "cellular", "name": "Signal", "requires": ("cellular.signal",),
     "platforms": ("android",)},
    {"id": "coverage", "name": "Coverage",
     "requires": ("cellular.signal", "cellular.location"),
     "platforms": ("android",)},
    {"id": "internet", "name": "Internet speed",
     "requires": ("network.route", "network.tcp")},
    {"id": "usage", "name": "Data usage", "requires": ("network.counters",)},
    {"id": "history", "name": "History"},
    {"id": "doctor", "name": "Setup check"},
)

_CAPABILITY_STATES = {
    "available": "available",
    "limited": "limited",
    "permission_required": "needs_setup",
    "unavailable": "needs_setup",
    "unsupported": "unsupported",
}
_STATE_PRIORITY = {
    "available": 0,
    "limited": 1,
    "needs_setup": 2,
    "unsupported": 3,
}


def _capability_index(capability_data):
    rows = capability_data.get("capabilities", [])
    return {
        row.get("id"): row
        for row in rows
        if isinstance(row, dict) and row.get("id")
    }


def _state_for(capability_id, index):
    row = index.get(capability_id)
    if row is None:
        return "needs_setup", (
            "No assessment is available for the " + capability_id + " requirement."
        )

    raw_status = row.get("status", "unknown")
    state = _CAPABILITY_STATES.get(raw_status, "needs_setup")
    reason = row.get("reason") or (capability_id + " is " + raw_status + ".")
    if row.get("requirements"):
        reason += " Requires: " + ", ".join(row["requirements"]) + "."
    if row.get("limitations"):
        reason += " " + " ".join(row["limitations"])
    return state, reason


def _combine(states):
    if not states:
        return "available"
    return max(states, key=lambda state: _STATE_PRIORITY[state])


def evaluate(capability_data):
    """Return per-tool availability while retaining all tools.

    Available and limited tools can appear in the main navigation.
    Needs-setup and unsupported tools remain discoverable in All tools.
    """
    if not isinstance(capability_data, dict):
        raise TypeError("Capability data must be a dictionary.")

    index = _capability_index(capability_data)
    platform = capability_data.get("platform", "unknown")
    results = []

    for definition in TOOL_DEFINITIONS:
        reasons = []
        states = []
        supported_platforms = definition.get("platforms")

        if supported_platforms and platform not in supported_platforms:
            state = "unsupported"
            reasons.append(
                "This tool requires " + " or ".join(supported_platforms) + "."
            )
        else:
            for capability_id in definition.get("requires", ()):
                item_state, reason = _state_for(capability_id, index)
                states.append(item_state)
                if item_state != "available":
                    reasons.append(reason)

            for alternatives in definition.get("any_of", ()):
                alternatives_found = [
                    _state_for(capability_id, index)
                    for capability_id in alternatives
                ]
                alternative_states = [item[0] for item in alternatives_found]
                if alternative_states and alternative_states[0] == "available":
                    best_state = "available"
                elif "available" in alternative_states or "limited" in alternative_states:
                    # A fallback works, but the preferred implementation is missing.
                    best_state = "limited"
                else:
                    best_state = min(
                        alternative_states,
                        key=lambda item: _STATE_PRIORITY[item],
                    )
                states.append(best_state)
                if best_state != "available":
                    reasons.extend(
                        reason for item_state, reason in alternatives_found
                        if item_state != "available"
                    )

            for capability_id in definition.get("optional", ()):
                optional_state, optional_reason = _state_for(capability_id, index)
                if optional_state != "available":
                    states.append("limited")
                    reasons.append(optional_reason)

            state = _combine(states)

        if state == "available":
            reason = "All required capabilities are available."
        else:
            reason = " ".join(dict.fromkeys(reasons))
            if definition.get("fallback_reason") and state != "unsupported":
                reason = (reason + " " + definition["fallback_reason"]).strip()

        results.append({
            "id": definition["id"],
            "name": definition["name"],
            "status": state,
            "available": state in ("available", "limited"),
            "reason": reason,
            "requirements": list(definition.get("requires", ())),
            "optional": list(definition.get("optional", ())),
            "platforms": list(supported_platforms or ()),
        })

    return {
        "platform": platform,
        "tools": results,
        "main_navigation": [
            item["id"] for item in results
            if item["status"] in ("available", "limited")
        ],
        "all_tools": [item["id"] for item in results],
    }
