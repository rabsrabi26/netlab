"""Pure, platform-neutral diagnostic result normalization."""
import copy
import math
from collections.abc import Mapping

SCHEMA_VERSION = "1.0"
EXECUTION_STATUSES = {"completed", "partial", "unavailable", "failed", "cancelled"}
SUMMARY_STATUSES = {"healthy", "attention", "critical", "informational", "inconclusive", "unavailable"}
FINDING_SEVERITIES = {"critical", "warning", "notice", "info"}
CONFIDENCE_LEVELS = {"high", "medium", "low", "unknown"}
_LEGACY_SEVERITY = {"bad": "warning", "warn": "warning", "good": "notice", "info": "info"}


def normalize_finding(legacy_finding, action, index):
    """Normalize a legacy finding without inventing evidence or confidence."""
    if not isinstance(legacy_finding, Mapping) or "text" not in legacy_finding:
        return None
    level = legacy_finding.get("level")
    key = level.strip().lower() if isinstance(level, str) else None
    message = legacy_finding["text"]
    if not isinstance(message, str):
        message = str(message)
    reason = "The legacy finding contains no structured evidence or confidence."
    if key not in _LEGACY_SEVERITY:
        reason += " Its original level is unknown or unsupported."
    return {
        "id": "{}.finding.{}".format(action, index),
        "category": "data_quality",
        "severity": _LEGACY_SEVERITY.get(key, "info"),
        "title": message,
        "message": message,
        "evidence": [],
        "confidence": "unknown",
        "confidence_reason": reason,
        "impact": None,
        "limitations": [],
        "tags": ["legacy"],
        "legacy": {"level": copy.deepcopy(level), "text": copy.deepcopy(legacy_finding["text"])},
    }


def _json_value(value):
    if value is None or isinstance(value, (str, bool, int)):
        return True
    if isinstance(value, float):
        return math.isfinite(value)
    if isinstance(value, list):
        return all(_json_value(item) for item in value)
    if isinstance(value, Mapping):
        return all(isinstance(k, str) and _json_value(v) for k, v in value.items())
    return False


def validate_result(result):
    """Validate the required envelope; raise ValueError when invalid."""
    if not isinstance(result, Mapping):
        raise ValueError("result must be a mapping")
    required = {
        "schema_version", "action", "status", "platform", "target", "summary",
        "measurements", "findings", "recommendations", "limitations", "errors", "legacy",
    }
    missing = sorted(required.difference(result))
    if missing:
        raise ValueError("missing required fields: " + ", ".join(missing))
    if result["schema_version"] != SCHEMA_VERSION:
        raise ValueError("unsupported schema_version")
    if not isinstance(result["action"], str) or not result["action"]:
        raise ValueError("action must be a non-empty string")
    if result["status"] not in EXECUTION_STATUSES:
        raise ValueError("invalid execution status")
    if not isinstance(result["platform"], Mapping):
        raise ValueError("platform must be a mapping")
    if result["target"] is not None and not isinstance(result["target"], Mapping):
        raise ValueError("target must be a mapping or None")
    if not isinstance(result["summary"], Mapping) or result["summary"].get("status") not in SUMMARY_STATUSES:
        raise ValueError("invalid summary status")
    for field in ("measurements", "findings", "recommendations", "limitations", "errors"):
        if not isinstance(result[field], list):
            raise ValueError("{} must be a list".format(field))
    for finding in result["findings"]:
        if not isinstance(finding, Mapping):
            raise ValueError("each finding must be a mapping")
        if finding.get("severity") not in FINDING_SEVERITIES:
            raise ValueError("invalid finding severity")
        if finding.get("confidence") not in CONFIDENCE_LEVELS:
            raise ValueError("invalid finding confidence")
    if not isinstance(result["legacy"], Mapping) or not isinstance(result["legacy"].get("data"), Mapping):
        raise ValueError("legacy.data must be a mapping")
    if not _json_value(result):
        raise ValueError("result contains a non-JSON value")
    return True


def normalize_result(action, legacy_data, context=None):
    """Wrap an existing action payload, preserving it exactly under legacy.data."""
    if not isinstance(action, str) or not action.strip():
        raise ValueError("action must be a non-empty string")
    if not isinstance(legacy_data, Mapping):
        raise TypeError("legacy_data must be a mapping")
    context = context if isinstance(context, Mapping) else {}
    legacy_copy = copy.deepcopy(dict(legacy_data))

    status = context.get("status", "completed")
    if status not in EXECUTION_STATUSES:
        status = "completed"

    raw_findings = legacy_copy.get("findings", [])
    findings = []
    if isinstance(raw_findings, list):
        for index, item in enumerate(raw_findings, 1):
            normalized = normalize_finding(item, action, index)
            if normalized is not None:
                findings.append(normalized)

    summary_status = context.get("summary_status")
    if summary_status not in SUMMARY_STATUSES:
        if status == "unavailable":
            summary_status = "unavailable"
        elif any(f["severity"] in {"critical", "warning"} for f in findings):
            summary_status = "attention"
        elif findings:
            summary_status = "informational"
        else:
            summary_status = "inconclusive"

    supplied_summary = context.get("summary")
    summary = {}
    if isinstance(supplied_summary, Mapping):
        for key in ("title", "message"):
            if key in supplied_summary:
                summary[key] = copy.deepcopy(supplied_summary[key])
    summary.setdefault("title", action.replace("_", " ").title())
    summary.setdefault(
        "message",
        "The diagnostic completed; there are no structured findings to summarize."
        if not findings else "Review the findings returned by this diagnostic.",
    )
    summary["status"] = summary_status

    raw_platform = context.get("platform")
    platform = {}
    if isinstance(raw_platform, Mapping):
        platform = {
            key: copy.deepcopy(raw_platform[key])
            for key in ("os", "os_version", "app_version", "capabilities")
            if key in raw_platform
        }
    target = copy.deepcopy(context.get("target")) if isinstance(context.get("target"), Mapping) else None

    result = {
        "schema_version": SCHEMA_VERSION,
        "action": action,
        "status": status,
        "platform": platform,
        "target": target,
        "summary": summary,
        "measurements": [],
        "findings": findings,
        "recommendations": [],
        "limitations": copy.deepcopy(context.get("limitations", [])) if isinstance(context.get("limitations", []), list) else [],
        "errors": copy.deepcopy(context.get("errors", [])) if isinstance(context.get("errors", []), list) else [],
        "legacy": {
            "kind": action,
            "label": copy.deepcopy(context.get("label", "")),
            "data": legacy_copy,
        },
    }
    for key in ("result_id", "started_at", "completed_at", "duration_ms"):
        if key in context:
            result[key] = copy.deepcopy(context[key])
    validate_result(result)
    return result
