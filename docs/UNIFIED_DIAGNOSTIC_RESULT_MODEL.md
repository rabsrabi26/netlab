# NetLab 1.0 — Unified Diagnostic Result Model

**Status:** Proposed contract for review; not implemented  
**Target branch:** `planning/netlab-1.0-blueprint`  
**Compatibility baseline:** NetLab 0.4.0 / SQLite schema version 1  
**Purpose:** Define a stable, platform-neutral envelope for measurements, findings and recommendations while preserving existing 0.4.0 result payloads.

---

## 1. Why this model is needed

The current application returns feature-specific dictionaries. Most diagnostics include a `findings` array, but each feature owns its own measurements and interpretation logic. The shared helper currently produces only:

```python
{"level": level, "text": text}
```

The service registry dispatches feature functions and persists their returned dictionaries directly as JSON in the existing `runs.data` column. This is simple and useful, but it does not yet provide a consistent contract for evidence provenance, confidence, limitations, recommendations, or machine-readable measurements.

**Design objective:** introduce a common envelope around the existing payload rather than rewrite every diagnostic at once.

## 2. Compatibility principles

1. Keep the existing action IDs and input parameters unchanged during the first migration stage.
2. Preserve every existing result field and nested value under `legacy.data`.
3. Do not change the current SQLite schema in the first implementation stage.
4. Add the normalized envelope as an additive representation in the JSON document.
5. Make conversion deterministic and idempotent.
6. Never fabricate measurements, evidence, confidence or recommendations during normalization.
7. Preserve the original finding text and level even when a normalized interpretation is unavailable.
8. Treat unknown fields and future enum values as forward-compatible data, not fatal errors.
9. Keep platform-specific collection separate from cross-platform interpretation.
10. Introduce schema migrations only after fixture-based compatibility tests prove the JSON contract.

## 3. Result envelope

A normalized result has this top-level shape:

```json
{
  "schema_version": "1.0",
  "result_id": "optional-stable-id",
  "action": "latency",
  "status": "completed",
  "started_at": "2026-12-11T10:00:00Z",
  "completed_at": "2026-12-11T10:00:03Z",
  "duration_ms": 3000,
  "platform": {
    "os": "windows",
    "os_version": "reported-version-or-null",
    "app_version": "0.4.0",
    "capabilities": []
  },
  "target": {
    "kind": "host",
    "value": "example.net"
  },
  "summary": {
    "title": "Connection test completed",
    "message": "The host responded to 20 probes.",
    "status": "healthy"
  },
  "measurements": [],
  "findings": [],
  "recommendations": [],
  "limitations": [],
  "errors": [],
  "legacy": {
    "kind": "latency",
    "label": "example.net",
    "data": {}
  }
}
```

The example is illustrative. A field is null or omitted when the application does not know it. The normalizer must not invent timestamps or platform details: if a reliable value is unavailable, omit it or use null according to the field definition.

### Top-level fields

| Field | Type | Required | Meaning |
|---|---|---:|---|
| `schema_version` | string | Yes | Version of this envelope contract |
| `result_id` | string/null | No | Stable result identifier if generated |
| `action` | string | Yes | Existing action identifier or `pcap_analysis` |
| `status` | enum | Yes | Execution outcome |
| `started_at` | ISO-8601 string/null | No | Actual start time when captured |
| `completed_at` | ISO-8601 string/null | No | Actual completion time when captured |
| `duration_ms` | number/null | No | Measured elapsed duration |
| `platform` | object | Yes | Known runtime context; unknown members omitted |
| `target` | object/null | No | Target/scope, sanitized |
| `summary` | object | Yes | Human-readable top-level interpretation |
| `measurements` | array | Yes | Structured values and units |
| `findings` | array | Yes | Evidence-linked observations/interpretations |
| `recommendations` | array | Yes | Safe, actionable next steps |
| `limitations` | array | Yes | Coverage and interpretation caveats |
| `errors` | array | Yes | Structured failures or warnings about execution |
| `legacy` | object | Yes during transition | Original 0.4.0 action, label and exact payload |

### Execution status

Use one of:
- `completed`: test ran to completion, regardless of whether findings are healthy or concerning.
- `partial`: some useful data was collected but coverage was incomplete.
- `unavailable`: required platform capability, permission or dependency was not available.
- `failed`: execution failed before a usable diagnostic result could be produced.
- `cancelled`: user or application cancelled the task.

Do not use result status to represent network health. A completed test can discover a critical finding. A failed test does not mean the network is unhealthy.

### Summary status

Use one of:
- `healthy`
- `attention`
- `critical`
- `informational`
- `inconclusive`
- `unavailable`

A summary status is an interpretation of the evidence, not the execution status. If there is insufficient evidence, use `inconclusive`.

## 4. Measurement contract

Measurements are the raw, structured observations. They should be usable by charts, comparisons, rules and exports without parsing prose.

```json
{
  "id": "latency.average",
  "name": "Average latency",
  "value": 42.5,
  "unit": "ms",
  "kind": "gauge",
  "source": {
    "module": "netlab.perf",
    "field": "summary.avg_ms"
  },
  "sample_count": 20,
  "observed_at": "2026-12-11T10:00:03Z",
  "quality": "measured"
}
```

### Measurement fields

| Field | Meaning |
|---|---|
| `id` | Stable dotted identifier, e.g. `latency.average` |
| `name` | Localizable display name |
| `value` | Numeric, string, boolean or structured value |
| `unit` | Standard unit such as ms, %, dBm, Mbps, bytes |
| `kind` | `gauge`, `counter`, `rate`, `count`, `category`, `state` |
| `source` | Module and source field or API that produced the value |
| `sample_count` | Number of samples when meaningful |
| `observed_at` | Observation timestamp when known |
| `quality` | `measured`, `estimated`, `derived`, `reported`, `unknown` |
| `dimensions` | Optional context such as interface, band, direction or protocol |

Rules:
- Preserve units explicitly; never infer a unit from the field name in downstream UI.
- Do not combine measurements with different units or incompatible test conditions.
- Mark OS-derived Wi-Fi signal estimates as `estimated`, not `measured`.
- Mark calculated values as `derived` and document their formula.
- Include sample count and test duration when available.
- Keep the raw legacy payload for exact backward compatibility.

## 5. Finding contract

A finding is an evidence-backed observation or interpretation. It is not simply a colored message.

```json
{
  "id": "wifi.open_network",
  "category": "security",
  "severity": "warning",
  "title": "An open Wi-Fi network was detected",
  "message": "This access point advertises no Wi-Fi authentication.",
  "evidence": [
    {
      "measurement_id": "wifi.security",
      "operator": "equals",
      "expected": "open",
      "observed": "open",
      "source": "netlab.wifi"
    }
  ],
  "confidence": "high",
  "confidence_reason": "The access point security mode was reported by the operating system.",
  "impact": "Other nearby users may be able to connect; traffic protection depends on the applications and services used.",
  "limitations": [],
  "tags": ["wifi", "authentication"]
}
```

### Finding fields

- `id`: stable rule/finding identifier.
- `category`: connectivity, performance, wifi, device, security, configuration, cellular, monitoring, setup or data_quality.
- `severity`: `critical`, `warning`, `notice`, `info`.
- `title` and `message`: plain-language explanation.
- `evidence`: references to measurement IDs or explicitly cited raw observations.
- `confidence`: `high`, `medium`, `low`, `unknown`.
- `confidence_reason`: why the confidence level is appropriate.
- `impact`: possible consequence, carefully worded.
- `limitations`: caveats specific to this finding.
- `tags`: optional classification.

Severity must not be confused with confidence. A potentially serious issue can have low confidence. A high-confidence informational observation is not a warning.

### Legacy finding mapping

| Existing level | Normalized severity | Rule |
|---|---|---|
| `bad` | `warning` by default | Do not automatically promote to critical without a reviewed rule |
| `warn` | `warning` | Preserve original level in legacy payload |
| `good` | `notice` | Positive observation, not a security guarantee |
| `info` | `info` | Informational observation |
| unknown | `info` | Preserve original value and mark interpretation unknown |

The original `level` and `text` must remain unchanged under `legacy.data.findings`. The mapping is intentionally conservative because old text findings do not always carry enough evidence to justify a stronger classification.

## 6. Recommendation contract

A recommendation is a proposed user action, separate from a finding.

```json
{
  "id": "wifi.secure-access-point",
  "title": "Use a secured Wi-Fi network",
  "action": "Connect to a trusted network using WPA2-AES or WPA3.",
  "reason": "The observed access point advertises open authentication.",
  "priority": "high",
  "effort": "low",
  "expected_benefit": "Reduces exposure to unauthenticated local network access.",
  "risk": "Confirm the network belongs to you or is trusted before changing networks.",
  "reversible": true,
  "requires_user_approval": true,
  "platform_instructions": {},
  "verification": {
    "action": "Run the Wi-Fi scan again.",
    "expected": "The selected network reports an authenticated security mode."
  },
  "finding_ids": ["wifi.open_network"]
}
```

### Recommendation fields

- Stable `id`, `title`, `action` and `reason`.
- `priority`: critical, high, normal or low.
- `effort`: low, medium or high.
- `expected_benefit`, `risk`, `reversible`.
- `requires_user_approval`: true for any action that changes settings or system state.
- `platform_instructions`: platform-specific guidance, not shell commands automatically executed by NetLab.
- `verification`: how to rerun a test and what evidence would indicate improvement.
- `finding_ids`: findings that justify this recommendation.

The first Advisor release should provide guidance only. It must not automatically modify DNS, firewall, routing, adapter, Wi-Fi or device settings.

## 7. Limitations and errors

Limitations describe what the test could not observe or what constrains interpretation. They are not necessarily failures.

Example:
```json
{
  "code": "wifi.signal_estimated",
  "message": "The operating system supplied a percentage converted to an approximate dBm value.",
  "scope": "measurements",
  "effect": "Signal comparisons may not match calibrated radio measurements."
}
```

Errors describe execution problems:
```json
{
  "code": "permission.denied",
  "message": "Packet capture requires elevated permissions on this system.",
  "stage": "capture",
  "retryable": true
}
```

Never include credentials, tokens, full packet payloads or unnecessary personal identifiers in errors.

## 8. Adapter strategy

Create a pure normalization layer, proposed location `netlab/results.py`, with functions conceptually equivalent to:

- `normalize_result(action, legacy_data, context=None)`
- `normalize_finding(legacy_finding, action, index)`
- `validate_result(result)`

The adapter should:
1. Accept the exact legacy action result.
2. Preserve it without mutation under `legacy.data`.
3. Normalize only fields that are explicitly understood.
4. Map legacy findings conservatively.
5. Mark unknown evidence and confidence as unknown.
6. Add measurements only when their source field and unit are known.
7. Return the envelope without changing the legacy feature functions.

Do not make the normalizer infer a diagnosis from arbitrary text. Feature-specific rules should create structured findings and measurements over time.

### Service integration

The service layer currently dispatches action functions and persists their raw dictionaries. During phase one, it should retain the original return value for existing callers and tests. A separately named method or versioned response field can expose the normalized representation. Do not silently replace the existing `data` field consumed by the UI, history, CSV export or known-device lookup.

A recommended transitional representation for API clients is:
```json
{
  "id": 123,
  "kind": "latency",
  "label": "example.net",
  "data": {"host": "example.net", "findings": []},
  "normalized": {"schema_version": "1.0"}
}
```

This is a proposal. Exact API placement must be checked against all current consumers before implementation.

## 9. Persistence and migration strategy

**Phase one: no SQLite schema migration.**

The existing `runs(id, ts, kind, label, data)` table and schema version 1 remain unchanged. The legacy JSON remains authoritative for historical rows. Normalization can happen at the service/API boundary or be stored additively only after a migration decision.

**Phase two: optional schema version 2.**

Only consider a database migration if query performance, indexed filtering or recommendation history requires it. Candidate tables may include:
- normalized result metadata linked to `runs.id`
- measurement records linked to a result
- finding records linked to a result
- recommendation records linked to findings

Do not create duplicate sources of truth prematurely. JSON envelope storage may be sufficient for early 1.0 work.

Migration requirements:
- Preserve every existing row byte-for-byte where practical.
- Make migrations transactional and idempotent.
- Test legacy DBs, fresh DBs, rollback and newer-version rejection.
- Verify backups and data preservation on Windows portable and installed modes.
- Do not perform automatic destructive migration.

## 10. Initial mapping of current actions

| Action | Candidate structured measurements | Known caveats |
|---|---|---|
| `discovery` | device count, host IP/MAC/vendor, open ports | ARP/ping/TCP coverage is incomplete; MAC visibility varies by OS |
| `latency` | sent/received/loss %, average/min/max/p95/jitter ms | Probe method, count and destination affect interpretation |
| `dns` | resolution success, lookup duration ms, resolved addresses | Cached vs uncached queries; resolver context |
| `traceroute` | hop count, per-hop RTT ms, reached flag | Silent hops are common; route can change |
| `throughput` | upload/download Mbps, bytes, duration | Single TCP stream and receiver/network constraints |
| `internet` | download/upload Mbps, request time ms, transfer MB | External endpoint, data usage and internet exposure |
| `receiver` | running state, bind host, port | Transient service state, not a network-health test |
| `wifi` | SSID/BSSID, channel, band, width, signal, security | Signal may be estimated; scan restrictions vary |
| `snmp` | interface status, counters, utilization %, errors | Agent support, credentials, polling interval |
| `capture` | packets, protocols, endpoints, events | Permissions, platform restrictions, sensitive packet data |
| `cellular` | RAT, RSRP/RSRQ/SINR/dBm, serving/neighbor cells | Android/Termux API and device support vary |
| `coverage_sample` | location, accuracy, cell/network metadata | Sensitive location data; explicit permission and redaction |
| `usage` | bytes sent/received, interval and rate | Counter resets, virtual adapters, OS restrictions |
| `doctor` | dependency/capability check status | Environment health, not network health |
| `pcap_analysis` | packet/protocol/event counts | Offline file may contain sensitive payload/identifiers |

This table is a mapping plan, not a claim that every field is currently emitted in a uniform structure.

## 11. Acceptance criteria for implementation

The first code implementation is complete only when:

1. A new pure result module defines and validates the envelope.
2. Every existing action can be normalized without changing its legacy result.
3. Unknown or missing values do not cause fabricated measurements or false confidence.
4. Legacy finding levels/text are preserved exactly.
5. Normalization is deterministic and idempotent.
6. Existing API responses, UI behavior, history, CSV export and known-device detection remain compatible.
7. No SQLite schema change is needed for phase one.
8. Unit tests cover all legacy levels, statuses, missing fields, unknown fields and malformed results.
9. Fixture tests cover every action and representative platform-limited results.
10. Existing test suite remains green; Windows portable/installer regression checks remain available.
11. Documentation explains the difference between execution status, network-health status, finding severity and confidence.

## 12. Implementation phases

- **R0 — Contract review:** approve field names, enums, compatibility boundary and examples.
- **R1 — Pure model:** implement data structures, validation and normalization functions.
- **R2 — Fixtures:** capture representative sanitized legacy payloads from every action.
- **R3 — Service/API adapter:** expose normalized results additively without changing legacy clients.
- **R4 — Structured producers:** migrate one feature at a time to emit explicit measurements/findings.
- **R5 — Advisor rules:** implement deterministic, evidence-linked recommendations.
- **R6 — Persistence decision:** assess whether JSON envelope storage is sufficient or schema version 2 is justified.

**No production implementation is authorized by this document alone.** The next step is review and approval of the contract, followed by a separate, scoped implementation change.
