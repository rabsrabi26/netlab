# NetLab 1.0 — Product & Technical Blueprint

**Document status:** Planning baseline  
**Target release:** NetLab 1.0 (date not committed)  
**Planning branch:** `planning/netlab-1.0-blueprint`  
**Baseline:** NetLab 0.4.0, commit `0065043aa591a90ec131f2425da45b0e852b8aaf`  
**Repository:** https://github.com/rabsrabi26/netlab

> This document separates verified 0.4.0 capabilities from proposed 1.0 work. A feature listed as proposed is not implemented merely because it appears here. Platform support must be verified on real hardware and supported operating-system versions before it is advertised.

---

## 1. Product vision

NetLab 1.0 is intended to be a privacy-conscious, standalone network health, diagnostics, optimization and security assistant for Windows, Linux and Android.

**Product promise:** Help people understand what is happening on their network, identify likely causes of problems, decide what to do next, and verify whether an action helped—without requiring them to be network engineers.

NetLab is not intended to be only a dashboard of raw metrics, a generic speed-test utility, or a browser-only service.

### Product principles

1. **Explain, don't merely measure.** Every user-facing test should explain its result in clear language.
2. **Evidence before conclusions.** Distinguish observations, interpretations, hypotheses and recommendations.
3. **Local-first and privacy-conscious.** Prefer local processing and storage. Make data collection, retention, export and deletion understandable.
4. **Standalone applications.** Windows and Linux remain desktop applications; Android is planned as a native mobile application. A browser dashboard may remain useful for development or optional local access, but is not the primary product.
5. **Platform-aware behavior.** Detect capabilities and permissions, explain unavailable features, and offer safe alternatives where possible.
6. **User-controlled changes.** Never change network, firewall, DNS, routing or device settings without explicit informed approval.
7. **Useful to beginners and advanced users.** Show a clear summary first and make technical detail available on demand.
8. **No unsupported security claims.** A signal, anomaly or exposed service is not automatically proof of compromise or vulnerability.
9. **Reproducible testing.** Record test conditions, timestamps, limitations and relevant environment information.
10. **Maintainable shared foundations.** Reuse domain logic and result contracts where practical, while allowing platform-specific implementations.

## 2. Users and primary jobs

### Primary audiences

- Home users troubleshooting Wi-Fi, connectivity and performance.
- Students and learners exploring networking concepts.
- Power users and IT support staff who need deeper diagnostics.
- Users who want to understand basic network-security posture without being misled by simplistic scores.

### Core user journeys

1. **Understand network status:** Open NetLab and see the active connection, basic health indicators and any current limitations.
2. **Diagnose a problem:** Run a guided test, understand the result, investigate likely causes and save or share a report.
3. **Improve performance:** Compare measurements, receive evidence-based suggestions and rerun tests to verify changes.
4. **Review security posture:** Run safe, authorized checks and understand what was observed, what remains unknown and what actions are appropriate.
5. **Understand a test:** Open any result to see plain-language meaning, technical evidence, confidence and limitations.

## 3. Verified 0.4.0 baseline

The following capabilities are present in the repository at the planning baseline. Exact availability depends on operating system, installed tools, hardware, permissions and configuration.

### Existing shared or platform-adapted capabilities

- Network/interface and route discovery.
- Reachability and latency testing, including ping and TCP-based alternatives.
- Jitter and packet-loss measurements where the selected test supports them.
- DNS resolution diagnostics.
- Traceroute or platform-appropriate fallback behavior.
- Throughput testing and a separate throughput-server mode.
- Local network discovery and device information.
- Wi-Fi scan data and channel-related analysis where supported by the platform.
- Wi-Fi survey/coverage workflow foundations.
- Packet capture capability detection and packet/PCAP analysis integrations.
- SNMP monitoring, including v2c/v3 support.
- Android/Termux cellular signal and cell information, location-based coverage sampling and data-usage counters.
- Setup/doctor checks and platform capability detection.
- Background task handling, cancellation and progress/result workflows.
- SQLite-backed local persistence and CSV export functionality.
- Windows desktop packaging, portable mode and installer.

### Current application delivery

- **Windows:** 0.4.0 has a tested portable ZIP and installable EXE. The desktop window is provided through pywebview around the local dashboard. Windows storage paths distinguish portable and installed modes.
- **Linux:** Shared Python functionality and Linux-aware command integrations exist in the codebase. A complete Linux release, hardware compatibility and packaging are not yet validated.
- **Android:** The current implementation is a Termux-based prototype using Python and Termux:API. It is not yet a native Kotlin/Jetpack Compose application.

### Known baseline limitations

- Some capabilities depend on external executables, drivers, permissions, privileges or optional packages.
- A test may be unavailable or return partial information on a given platform.
- The current frontend contains a large JavaScript application file and needs maintainability review before substantial UI expansion.
- Existing findings are not yet a single consistent, evidence-rich recommendation system.
- Existing architecture and user documentation need reconciliation with the 0.4.0 implementation and release.
- The 185-test result recorded during the 0.4.0 Windows release is a historical baseline, not a claim that tests were rerun for this document.

## 4. Product areas and feature status

Status labels:
- **Existing:** present in the 0.4.0 codebase; still requires platform-specific verification.
- **Partial:** foundation exists, but experience, coverage or validation is incomplete.
- **Proposed:** new 1.0 scope; not implemented or promised yet.
- **Research:** requires feasibility, privacy, safety or platform investigation before commitment.

| Product area | 0.4.0 status | 1.0 direction |
|---|---|---|
| Network overview | Partial | Unified connection and health summary |
| Connectivity and latency | Existing | Guided diagnosis and history |
| DNS diagnostics | Existing | Explain resolver behavior and safe checks |
| Throughput | Existing | Repeatable tests and comparisons |
| Local device discovery | Existing/partial | Clear device inventory with privacy controls |
| Wi-Fi analysis | Existing/partial | Signal, channel and coverage explanations |
| Packet capture and analysis | Existing/partial | Safer capture workflow, filters and redaction |
| SNMP monitoring | Existing | Improve setup guidance and result explanations |
| Cellular signal and coverage | Android Termux prototype | Native Android capability investigation |
| Security checks | Partial/research | Safe configuration and exposure checks |
| Recommendation engine | Partial foundations | Shared evidence-based findings and actions |
| Reports and history | Existing/partial | Consistent reports and before/after comparison |
| Cross-platform desktop | Partial | Verified Windows and Linux distributions |
| Native Android | Not implemented | Native mobile client |

### Proposed top-level navigation

1. **Overview** — current connection, status, important findings and shortcuts.
2. **Diagnostics** — guided tests, troubleshooting workflows and test history.
3. **Wi-Fi** — signal, channel, nearby networks and coverage tools where supported.
4. **Devices** — local discovery and device information, with clear scan scope.
5. **Security** — safe checks, evidence, limitations and remediation guidance.
6. **Advisor** — prioritized findings and recommendations based on collected evidence.
7. **Reports** — saved results, comparisons, exports and diagnostic sessions.
8. **Tools** — full catalog, including unavailable tools with explanations.

Navigation must not imply that a capability is available when the platform cannot provide it. Unavailable tools should explain the missing dependency, permission or platform limitation and show a safe alternative if one exists.

## 5. Result, finding and recommendation model

A common result contract is a foundational 1.0 requirement. The exact schema must be reviewed against current service and storage code before implementation.

Each diagnostic result should preserve:

- Test identifier and display name.
- Start/end timestamps and duration.
- Platform and relevant test environment.
- Inputs and target scope, excluding unnecessary sensitive data.
- Raw measurements and units.
- Status: healthy, attention, critical, informational, unavailable, failed or inconclusive.
- Data-quality and completeness indicators.
- Error details suitable for troubleshooting.
- References to the test implementation/version where useful.

Each **finding** should contain:

- A stable finding identifier and category.
- Observed evidence, including values, units and source test.
- Severity and rationale.
- Plain-language summary.
- What the result means and possible user impact.
- Confidence level and known limitations.
- Possible causes, clearly labelled as hypotheses when not proven.

Each **recommendation** should contain:

- A clear action and reason.
- Priority and expected benefit.
- Preconditions, risks and reversibility.
- Platform-specific instructions.
- Whether the action is informational or changes system configuration.
- A verification procedure and expected measurement.
- Evidence links to the finding(s) that motivated it.

### Required explanation layout

1. **What NetLab measured**
2. **What the result means**
3. **Why it may matter**
4. **What may cause it** — distinguish confirmed cause from possibilities.
5. **What the user can do**
6. **How to verify the result**
7. **Technical details** — expandable

Do not turn every metric into a universal good/bad threshold. Thresholds must be contextual, documented and testable. Where the available evidence is insufficient, say so.

## 6. NetLab Advisor

The Advisor is a proposed rule-driven analysis and recommendation layer, not an autonomous network administrator.

### Initial design

- Consume normalized results and findings from existing diagnostics.
- Apply versioned, documented rules.
- Link each conclusion to source measurements.
- Rank recommendations by impact, confidence, urgency and user effort.
- Detect conflicting or stale evidence.
- Avoid duplicate recommendations for the same underlying issue.
- Explain missing evidence and suggest the next safe diagnostic.
- Support before/after comparison to verify whether an action helped.

### Scoring policy

A single network-health score is optional and must not be introduced until its methodology is defensible. If used, it must:
- Show its component dimensions and weights.
- Indicate data coverage and confidence.
- Avoid penalizing unavailable tests as failures.
- Avoid presenting a precise number when evidence is sparse.
- Never imply that a good score proves a network is secure.

Security posture should be presented separately from performance and connectivity.

### Safety boundaries

- No automatic firewall, DNS, routing, adapter, Wi-Fi or system setting changes.
- No intrusive scans of networks without clear user authorization and scope.
- No claim that a device is malicious solely because it is unknown.
- No claim of compromise solely from an open port, certificate warning or anomaly.
- No collection or display of passwords, tokens, subscriber identifiers or unnecessary personal identifiers.
- Destructive or disruptive actions are out of scope unless separately designed with safeguards and explicit confirmation.

## 7. UI and visual identity direction

### Experience goals

- Modern, calm, technical and approachable.
- Clear hierarchy: summary first, details on demand.
- Consistent light and dark themes.
- Responsive desktop layouts and touch-first Android layouts.
- Accessible contrast, keyboard navigation, scalable text and readable charts.
- Consistent terminology, units, statuses and icon meanings.
- Loading, empty, permission-denied, unsupported, partial and error states designed as first-class UI states.

### Proposed visual direction

A restrained technical identity using a deep ink/navy foundation, a clear teal signal accent and neutral surfaces. Color must never be the only way to communicate status.

This is a design direction, not a finalized brand specification. Existing logo assets should be reviewed before replacement.

### Brand and asset deliverables

- Primary logo and standalone symbol.
- Monochrome and reversed logo variants.
- Windows ICO and installer assets.
- Linux icon assets and desktop entry artwork.
- Android adaptive foreground/background icons.
- App splash/launch assets where appropriate.
- Shared color, typography, spacing, radius and elevation tokens.
- UI component states and iconography rules.

Logo and icon design should be approved through visual previews before assets are integrated into the application.

## 8. Technical architecture direction

The architecture should evolve from the existing code rather than assume a full rewrite.

### Logical layers

1. **Platform adapters:** Windows, Linux and Android APIs, commands, permissions and capability detection.
2. **Networking/domain modules:** discovery, connectivity, Wi-Fi, performance, packet analysis and security checks.
3. **Application services:** workflows, task lifecycle, cancellation, settings and orchestration.
4. **Result and analysis layer:** normalized measurements, findings, rule evaluation and recommendations.
5. **Persistence and reporting:** local database, migrations, history, export and redaction.
6. **Presentation clients:** Windows/Linux desktop and Android native UI.

### Architectural requirements

- Keep platform-specific code behind explicit adapters.
- Keep domain logic independent of presentation wherever practical.
- Define stable, versioned result contracts.
- Avoid coupling tests to shell output where a structured API is available.
- Centralize capability detection and permission explanations.
- Keep long-running tests cancellable and prevent UI blocking.
- Make data retention and export behavior explicit.
- Use database migrations and backward-compatibility tests.
- Document local service/network exposure and bind to localhost by default.
- Keep LAN access opt-in, scoped and clearly labelled as unencrypted/unauthenticated if that remains its implementation.

### Android architecture decision — research required

The target is a native Android application, with Kotlin and Jetpack Compose as the proposed UI technology. The current Termux Python implementation is a prototype/reference, not the native client.

Before selecting how much networking logic can be shared, compare:
- Native Android APIs and Kotlin implementations.
- Reuse of existing Python logic where technically and operationally appropriate.
- A narrowly scoped local/native bridge, if justified.
- Permission, background-execution, battery and Play distribution constraints.

Do not assume Android exposes desktop-equivalent Wi-Fi scanning, packet capture, interface details or cellular data. Each capability needs a documented API/permission/OS-version assessment.

## 9. Platform delivery strategy

### Windows

- Maintain the 0.4.0 portable ZIP and installer behavior.
- Preserve portable data isolation and installed data locations.
- Preserve user data during upgrades.
- Improve update and rollback guidance.
- Maintain signed-build readiness as a future release concern.
- Test supported Windows versions, permissions and optional drivers.

### Linux

- Begin with a real-device compatibility pass on a clearly defined distribution baseline.
- Test interface discovery, routes, DNS, ping/traceroute, Wi-Fi, packet capture and permissions.
- Document optional dependencies and installation guidance.
- Validate desktop integration, data directories and clean uninstall behavior.
- Evaluate AppImage and Debian package delivery after dependency and desktop integration are understood. Do not promise formats until tested.
- Test on at least one additional distribution before claiming broad Linux support.

### Android

- Build a native mobile UX rather than simply shrinking the desktop dashboard.
- Use Android-supported network APIs and request only necessary permissions.
- Explain permission rationale and unavailable/restricted APIs.
- Design battery-conscious foreground/background behavior.
- Treat cellular signal, Wi-Fi and location features as permission- and device-dependent.
- Validate on real devices and supported Android versions.
- Define the APK/AAB distribution path after architecture and signing decisions.

## 10. Privacy and security requirements

- Local-first by default; no mandatory account or cloud telemetry is assumed.
- Explain what each scan collects and its scope before execution.
- Keep sensitive identifiers out of logs and reports unless essential.
- Provide export and deletion controls for locally stored history.
- Offer redaction for IP addresses, MAC addresses, SSIDs, cell identifiers, GPS coordinates and packet payloads.
- Avoid capturing payloads by default when metadata is sufficient.
- Warn before sharing packet captures or reports that may contain sensitive information.
- Use secure handling for secrets and SNMP credentials; never include credentials in logs.
- Restrict local services to loopback by default.
- Treat LAN mode and throughput-server mode as explicit, trusted-network-only features unless authentication and transport security are added.
- Document threat model, trust boundaries and limitations.

## 11. Testing and quality strategy

### Test layers

1. **Unit tests:** parsing, calculations, thresholds, rules, normalization and platform-independent logic.
2. **Contract tests:** result schemas, service boundaries, API responses and database migrations.
3. **Platform integration tests:** real commands/APIs, permission handling, interface variations and optional dependencies.
4. **Hardware tests:** Wi-Fi adapters, packet capture, cellular APIs and representative network environments.
5. **UI tests:** navigation, accessibility, empty/loading/error states and result explanations.
6. **Packaging tests:** clean install, launch, upgrade, uninstall, data preservation and portable isolation.
7. **Regression tests:** ensure existing 0.4.0 workflows remain functional.
8. **Security/privacy tests:** secret redaction, scope enforcement, safe defaults and local service exposure.

### Every diagnostic test should verify

- Correct measurement and units.
- Timeouts and cancellation.
- Partial results and unsupported capabilities.
- Permission and dependency failures.
- Clear user-facing explanations.
- No false certainty in findings.
- Data persistence and export behavior.
- Safe behavior on unexpected input and unreachable targets.

CI should run deterministic tests on supported operating systems. Hardware-dependent tests should be separated and recorded with device, OS, adapter and permission details. Third-party internet speed tests must not be required for a deterministic build pass.

### Release gates

A platform is not release-ready merely because unit tests pass. It must also pass its packaging, install/upgrade, real-device smoke tests, privacy checks and documented acceptance criteria.

## 12. Roadmap and milestones

Milestones are ordered by dependency, not calendar date. Dates and release promises are intentionally unset.

| Milestone | Deliverable | Exit criteria |
|---|---|---|
| M0 — Blueprint | Product, architecture, platform and test plan | Reviewed and agreed |
| M1 — Inventory | Code/module/dependency/platform matrix | Existing behavior and gaps verified |
| M2 — Design system | Logo direction, tokens, navigation and UI prototypes | Visual direction approved |
| M3 — Result model | Normalized results, findings and recommendation contracts | Contract and migration tests pass |
| M4 — Advisor foundation | Evidence-linked rules and explanations | Findings trace to reproducible measurements |
| M5 — Linux validation | Linux compatibility and packaging | Real-device and clean-install gates pass |
| M6 — Desktop UX | Redesigned Windows/Linux experience | Accessibility and regression checks pass |
| M7 — Android foundation | Native client and platform capability matrix | Real-device permission and lifecycle tests pass |
| M8 — 1.0 hardening | Security, privacy, docs and cross-platform release | All platform-specific release gates pass |

### Immediate next tasks

1. Complete a repository inventory: source modules, routes, UI screens, database schema/migrations, tests, dependencies and packaging.
2. Reconcile README and architecture documentation with 0.4.0 reality.
3. Create a verified feature/platform matrix, including required permissions and dependencies.
4. Inspect existing result/finding/task contracts and propose a backward-compatible normalized model.
5. Produce UI navigation and screen specifications.
6. Create logo/icon design briefs and visual previews before implementation.
7. Turn the roadmap into small, reviewable issues or milestones.

## 13. Scope control and decision log

The following are proposed decisions for review, not irreversible commitments:

- Product positioning: network health, diagnostics, optimization and security assistant.
- Standalone Windows/Linux desktop applications and a native Android application.
- Local-first operation without a mandatory account.
- Shared evidence-based explanation and recommendation model.
- Linux validation before committing to broad Linux compatibility.
- Android native architecture feasibility review before implementation.
- No automatic network configuration changes.
- No release date until platform acceptance criteria are met.

Any feature that requires elevated privileges, intrusive scanning, cloud services, telemetry, or collection of sensitive data requires a separate design and explicit user-facing consent.

---

## Appendix A — Repository baseline references

The following paths were inspected or identified during the 0.4.0 repository audit. This is a starting map, not a complete file-by-file inventory.

- `README.md`
- `CHANGELOG.md`
- `run.py`
- `netlab/desktop.py`
- `netlab/paths.py`
- `netlab/mobile.py`
- `netlab/doctor.py`
- `netlab/web/manifest.json`
- `netlab/web/logo.svg`
- `netlab/web/app.js`
- `.github/workflows/tests.yml`
- `start-android.sh`
- `tests/`

## Appendix B — Definition of done for NetLab 1.0

NetLab 1.0 is ready only when:

- Product scope and supported platforms are explicit.
- Every advertised feature has a verified capability/permission statement.
- Core results use documented contracts and preserve evidence.
- User-facing explanations are understandable, accurate and appropriately cautious.
- Recommendations are traceable to evidence and include verification steps.
- Privacy controls and safe defaults are tested.
- Windows and Linux packages pass clean install/upgrade tests.
- Android is a native, real-device-tested application if included in the 1.0 release scope.
- Documentation matches actual implementation.
- Release artifacts, checksums, test evidence and known limitations are published.
