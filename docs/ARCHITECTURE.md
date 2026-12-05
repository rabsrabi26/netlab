# NetLab Architecture Blueprint

**Document:** Architecture Blueprint v1.1\
**Project:** NetLab\
**Repository:** https://github.com/rabsrabi26/netlab\
**Status:** Proposed target architecture; current-state observations reflect the application service-layer extraction in commit `d55d8eb`. The broader platform-adapter and standalone application work remains planned.\
**License direction:** Apache License 2.0\
**Primary platforms:** Windows, Linux, Android\
**Product direction:** Free, open-source, local-first network toolkit

------------------------------------------------------------------------

## 1. Purpose

This document defines the architectural direction for NetLab as it grows
from its current Python-based network toolkit into a reliable,
cross-platform application for home users, students, technicians,
network engineers, and enterprise or ISP/telecom environments.

The goal is to evolve the existing project safely---not to replace it
with a ground-up rewrite. The current application should remain usable
while its internal boundaries become clearer and new platform
implementations are introduced.

The architecture must support:

-   Windows desktop software.
-   Linux desktop software and packages.
-   A native Android application using platform-appropriate technology, to be selected and validated through a prototype.
-   Shared network analysis and data contracts across platforms.
-   Hardware- and permission-aware feature availability.
-   Local-first operation, with no mandatory cloud account.
-   Professional network diagnostics and engineering workflows.
-   Consistent reports and exported data.
-   An open-source, free product without feature paywalls or
    subscriptions.

## 2. Architectural principles

### 2.1 Evolve incrementally

Preserve working functionality and refactor in small, testable steps.
Avoid a wholesale rewrite of the current Python backend or web
interface. Every migration should have a clear benefit, tests, and a
rollback path.

### 2.2 Separate feature logic from the user interface

Network calculations, protocol parsing, validation, and analysis must
not depend on a particular screen or UI framework. The same feature
logic should be callable from a desktop interface, command-line
workflow, automated test, or service layer.

### 2.3 Isolate operating-system integrations

Windows, Linux, and Android expose different APIs, permissions, drivers,
and hardware capabilities. Platform-specific code belongs behind
explicit adapters rather than being scattered through feature
implementations.

### 2.4 Report capability honestly

A feature must distinguish among:

-   **Available:** the platform and device support the feature and it
    can currently run.
-   **Permission required:** support exists, but the user must grant
    permission or elevate the process.
-   **Limited:** some functionality is available, but hardware, OS
    policy, driver, or environment restrictions apply.
-   **Unsupported:** the platform or device does not provide the
    required capability.

Do not show a feature as available merely because its menu item exists.
Do not report a missing permission as unsupported hardware.

### 2.5 Local-first and privacy-conscious

Core workflows should run locally. Network scans and captures should be
user-initiated and clearly scoped. Credentials, identifiers, and
sensitive packet data must not be exposed in logs, reports, or
diagnostic output without an explicit need and user consent.

### 2.6 Consistent cross-platform results

Platforms may collect data differently, but shared models should
normalize the results. A scan or report should have a predictable
structure regardless of whether it was produced on Windows, Linux, or
Android.

### 2.7 Test what can actually be tested

Unit tests validate algorithms and parsing. They do not prove that a
feature works with a physical Wi-Fi adapter, cellular modem,
packet-capture driver, or real LAN. Platform integration and end-to-end
tests are required before claiming hardware-level support.

## 3. Current architecture

### 3.1 Current shape

NetLab is currently a **modular monolith**:

1.  A Python application starts through `run.py`.
2.  A Python HTTP server in `netlab/server.py` exposes API endpoints and
    serves static web assets.
3.  `netlab/services.py` provides shared application operations and
    workflow orchestration independently of HTTP and UI frameworks.
4.  The browser interface is implemented in `netlab/web/` and
    communicates with the server through HTTP JSON requests.
5.  Feature modules perform discovery, performance tests, Wi-Fi
    analysis, cellular information, packet analysis, SNMP, and
    diagnostics.
6.  `netlab/store.py` persists run history in SQLite.
7.  Shared helpers and platform-specific integrations provide access to
    OS commands and native APIs.

The optional desktop launcher in `netlab/desktop.py` starts the same HTTP
server on loopback and opens the existing web interface in a pywebview
window. This is a transitional desktop shell, not a separate native
frontend or a packaged standalone application.

The service layer is an initial application boundary, not yet a fully
platform-independent core. It still uses the existing Python feature
modules and their current operating-system integrations.

This is a reasonable foundation for incremental development. It is not
yet a cleanly separated multi-platform architecture.

### 3.2 Current source areas

  ------------------------------------------------------------------------
  Area                    Current files            Responsibility
  ----------------------- ------------------------ -----------------------
  Application entry       `run.py`                 CLI arguments, startup,
                                                   server configuration

  Application services    `netlab/services.py`    Shared workflows, action
                                                   dispatch, persistence,
                                                   history and exports

  HTTP transport           `netlab/server.py`      HTTP routes, request
                                                   validation and responses

  Shared helpers          `netlab/common.py`       Platform detection,
                                                   command execution,
                                                   Termux helpers,
                                                   findings

  Discovery               `netlab/discovery.py`    Local subnet, host
                                                   discovery,
                                                   ARP/neighbour parsing,
                                                   port checks

  Performance             `netlab/perf.py`         Ping, latency, DNS,
                                                   traceroute, throughput
                                                   and internet tests

  Wi-Fi                   `netlab/wifi.py`,        Scanning, parsing,
                          `netlab/winwlan.py`      channel calculations,
                                                   Windows WLAN API

  Cellular/mobile         `netlab/mobile.py`       Termux-based cellular
                                                   and mobile network
                                                   information

  Packet analysis         `netlab/pcap.py`         PCAP/PCAPNG reading,
                                                   packet analysis,
                                                   live-capture
                                                   integrations

  802.11 analysis         `netlab/ieee80211.py`,   Information-element and
                          `netlab/wlanframes.py`   wireless-frame analysis

  SNMP                    `netlab/snmp.py`,        SNMP protocol
                          `netlab/aes.py`          operations and
                                                   cryptographic
                                                   primitives

  Diagnostics             `netlab/doctor.py`       Environment and feature
                                                   checks

  Persistence             `netlab/store.py`        SQLite storage and run
                                                   history

  Web interface           `netlab/web/app.js`,     Navigation, pages,
                          `style.css`,             rendering, charts and
                          `index.html`             API calls

  Tests                   `tests/`                 Unit, parser, protocol,
                                                   server and
                                                   platform-oriented tests
  ------------------------------------------------------------------------

`netlab/services.py` is the shared application service layer. It
coordinates action dispatch, result persistence, history, exports,
capability information and PCAP analysis. It does not depend on the
HTTP server or a UI framework.

`netlab/server.py` remains the HTTP transport for the existing browser
dashboard. Its handlers delegate application operations to
`NetLabServices`. The `server.actions()` compatibility wrapper remains
for existing callers and tests.
### 3.3 Current platform coverage

The code contains explicit Windows and Android/Termux paths, plus shared
command-based paths intended to work on Unix-like systems. Windows WLAN
access uses native Windows APIs. Android mobile information currently
depends on Termux commands and permissions.

A native Android application does **not** yet exist. Android support
through Termux must not be described as equivalent to a native Android
app.

Linux support is present in parts of the shared networking and
command-based code, and tests cover selected Linux-specific parsing and
interface behavior. That does not establish complete Linux feature
parity. Each feature needs validation on supported Linux distributions,
tools, privileges, and hardware.

### 3.4 Current API and interface

The existing web interface communicates with the Python HTTP server
through JSON requests and static assets. The server is a transport
adapter: it handles HTTP routing, request validation and responses.

Application workflows are coordinated by `NetLabServices` in
`netlab/services.py`. The service layer owns the shared action registry
and delegates to existing feature modules. It also coordinates
persistence, history, exports, capability information and PCAP
analysis. It does not import HTTP handler classes or a UI framework.

The current pywebview prototype is an explicit transitional exception:
it embeds the existing dashboard and loads it from a loopback HTTP server
bound to `127.0.0.1` on an OS-assigned port. It does not yet call the
application services directly from the desktop frontend.

Future native desktop frontends should call the application services
directly rather than making requests to the application's own HTTP server.
The HTTP interface can remain available for the existing browser
dashboard and other explicitly supported clients.

The current frontend is a substantial single JavaScript file. It
should be split gradually by feature and responsibility, preserving
existing behavior during the transition.

### 3.5 Current storage

SQLite is appropriate for local run history, settings, and structured
results. The current store should be retained and evolved with explicit
schema migrations rather than replaced without a demonstrated need.

### 3.6 Known operational constraints

-   Windows Wi-Fi scanning depends on the WLAN service, adapter, driver,
    and permissions.
-   Windows live packet capture may require elevation and platform
    capture facilities.
-   Android capabilities vary by device, Android version, vendor
    restrictions, permissions, and whether the feature is being accessed
    through Termux or a future native app.
-   Ordinary Android applications cannot assume unrestricted packet
    capture of all device traffic.
-   LAN dashboard mode currently uses plain HTTP and has no user
    authentication. It is intended only for a trusted private network
    and must not be treated as a secure remote administration service.
-   Loopback throughput results measure the local host/network stack and
    are not evidence of physical LAN throughput.

## 4. Target architecture

The target is a **shared network core with platform adapters and
multiple application frontends**.

``` text
                 NetLab applications
       +----------------+------------------+
       | Windows/Linux  | Native Android   |
       | desktop        | Platform-adapted |
       +--------+-------+---------+--------+
                |                 |
         Application services and workflows
                |                 |
       +--------+-----------------+--------+
       | Versioned models, contracts,       |
       | validation, findings and reports  |
       +--------+-----------------+--------+
                |                 |
       +--------+--------+--------+--------+
       | Shared network  | Feature         |
       | analysis core   | implementations |
       +--------+--------+-----------------+
                |                 |
       +--------+-----------------+--------+
       | Platform adapters: Windows, Linux,|
       | Android                            |
       +----------------+------------------+
                        |
              OS, drivers, hardware
```

The diagram represents logical boundaries. It does not require every
layer to become a separate process or package immediately.

### 4.1 Proposed repository organization

The following is a target structure, not a request to move all existing
files at once:

``` text
netlab/
├── apps/
│   ├── desktop/
│   └── android/
├── core/
│   ├── models/
│   ├── protocols/
│   ├── analysis/
│   ├── validation/
│   └── capabilities/
├── features/
│   ├── discovery/
│   ├── diagnostics/
│   ├── performance/
│   ├── wifi/
│   ├── cellular/
│   ├── packet_analysis/
│   └── snmp/
├── platforms/
│   ├── windows/
│   ├── linux/
│   └── android/
├── services/
├── api/
├── storage/
├── reports/
├── web/
└── tests/
```

The existing `netlab/` package can remain in place while
responsibilities are extracted. A migration should move one coherent
area at a time and retain compatibility imports or wrappers where
needed.

### 4.2 Shared core

The shared core should contain code that does not require a particular
UI or operating system:

-   Protocol parsing and encoding.
-   Network calculations and scoring.
-   Input validation and normalization.
-   Result models and finding severity.
-   PCAP/PCAPNG file parsing and offline analysis.
-   Wi-Fi channel and information-element calculations.
-   SNMP message encoding/decoding where transport-independent.
-   Report normalization and serialization.

The shared core should not directly invoke `netsh`, `nmcli`, Termux
commands, Windows APIs, Android framework APIs, or UI code.

### 4.3 Feature services

Feature services coordinate a workflow. For example, a discovery service
may:

1.  Obtain the current interface and subnet from a platform adapter.
2.  Validate the requested scan scope.
3.  Run discovery using the available platform mechanisms.
4.  Normalize device observations.
5.  Attach capability and limitation information.
6.  Persist the result and return it to the caller.

Services should depend on adapter interfaces, not concrete OS-specific
modules.

### 4.4 Platform adapters

Define narrow interfaces for platform operations, such as:

-   Network interface enumeration and address details.
-   Route and neighbour-table access.
-   ICMP and TCP probing where platform behavior differs.
-   Wi-Fi scan and adapter information.
-   Cellular and telephony information.
-   Live packet capture.
-   Process elevation and permission checks.
-   Network counters and system diagnostics.

Implement adapters separately for Windows, Linux, and Android. A feature
may use more than one adapter, but its orchestration should not need to
know the OS command syntax.

### 4.5 Application frontends

NetLab will use a **hybrid interface strategy**: shared visual identity,
terminology and interaction principles, with platform-adapted layouts
and controls. The goal is consistency without forcing desktop and
mobile users into identical navigation or interaction patterns.

The desktop and Android UI frameworks have not been selected. They
must be evaluated through working prototypes, packaging tests,
accessibility checks and platform integration tests before a permanent
choice is made.

**Windows and Linux desktop**

-   Continue using the Python core initially.
-   Keep the existing browser UI operational while it is modularized.
-   Have desktop frontends call `NetLabServices` directly.
    Retain HTTP as the transport for the existing browser dashboard
    and explicitly supported clients.
-   An initial pywebview shell has been tested on Windows. It reuses the
    existing dashboard through a localhost HTTP server; basic launch,
    rendering, and normal shutdown have been verified.
-   Treat this shell as a prototype. Continue evaluating accessibility,
    lifecycle failure handling, security, and platform integration before
    selecting a permanent desktop architecture.
-   Provide standalone Windows distribution and appropriate Linux
    packages when the packaging strategy is validated.

**Android**

-   Build a separate native Android application. Select its UI
    technology after evaluating the prototype, Android API access,
    packaging, maintainability and shared-contract requirements.
-   Use Android platform APIs such as `ConnectivityManager`,
    `WifiManager`, and `TelephonyManager` where permitted and
    appropriate.
-   Implement Android-specific capability checks and runtime permission
    flows.
-   Reuse shared contracts and analysis rules through documented JSON
    models initially. Do not force the Python runtime into the Android
    application.
-   Treat Android OS restrictions as product constraints; do not promise
    unrestricted monitor mode, cellular measurements, or packet capture
    on every device.

## 5. Cross-platform data contracts

Cross-platform consistency depends on stable data models. Define and
document versioned JSON contracts before multiple frontends
independently implement the same feature.

Initial contract families:

  -----------------------------------------------------------------------
  Contract                            Purpose
  ----------------------------------- -----------------------------------
  `CapabilityReport`                  Supported, permission-required,
                                      limited, or unsupported features

  `NetworkInterface`                  Interface identity, type,
                                      addresses, state and link metadata

  `DeviceObservation`                 A discovered host and the evidence
                                      used to identify it

  `DiscoveryResult`                   Scan scope, timing, devices,
                                      warnings and summary

  `WifiAccessPoint`                   SSID/BSSID when permitted, channel,
                                      band, signal and security metadata

  `CellularObservation`               Technology, signal metrics and
                                      privacy-filtered cell information

  `PerformanceResult`                 Ping, latency, jitter, loss, DNS,
                                      route and throughput measurements

  `PacketAnalysisResult`              Capture metadata, protocol counts,
                                      flows and findings

  `SnmpResult`                        Target, version, queried OIDs,
                                      values and sanitized errors

  `Finding`                           Severity, title, explanation,
                                      evidence and recommended next step

  `ReportMetadata`                    Schema version, app version,
                                      platform, timestamp and provenance
  -----------------------------------------------------------------------

### 5.1 Contract rules

-   Include a `schema_version` in persisted and exported structured
    results.
-   Include timestamps with an explicit timezone or UTC representation.
-   Use stable field names and documented units.
-   Represent unavailable values as null or an explicit status; do not
    silently substitute zero.
-   Distinguish measured values from estimates and inferred values.
-   Include provenance where it matters: source adapter, interface,
    measurement method, and relevant limitations.
-   Avoid exposing private identifiers by default.
-   Make additions backward-compatible where practical. Breaking changes
    require a schema version change and migration notes.
-   Keep JSON as the common interchange format. CSV can be provided for
    tabular exports. PDF reporting can follow after result models
    stabilize.

## 6. Capability detection and permissions

Capability detection is a first-class service, not a collection of ad
hoc UI checks.

A capability record should identify:

-   Capability key and display name.
-   State: `available`, `permission_required`, `limited`, or
    `unsupported`.
-   Human-readable reason.
-   Required permission or privilege, if any.
-   Relevant adapter and hardware evidence.
-   Optional action the user can take to enable it.

Examples:

  -----------------------------------------------------------------------
  Feature           Windows           Linux             Android
  ----------------- ----------------- ----------------- -----------------
  Local host        Depends on        Depends on tools, Depends on
  discovery         interface,        interface and     network APIs and
                    firewall and scan privileges        OS restrictions
                    permissions

  Wi-Fi scan        WLAN service,     Wireless          Wi-Fi hardware,
                    adapter and       interface, driver Android version
                    driver            and available     and runtime
                                      system tools      permissions

  Cellular details  Usually not       Hardware/modem    Telephony
                    available on      and driver        hardware, API
                    ordinary desktop  dependent         access and
                    hardware                            permissions

  Live packet       Capture facility, Capture           Strong OS
  capture           driver and        library/tool and  restrictions;
                    elevation may be  privileges may be device and
                    required          required          implementation
                                                        dependent

  Offline PCAP      Supported by      Supported by      Possible if file
  analysis          shared parser     shared parser     access and
                                                        performance allow
  -----------------------------------------------------------------------

These are capability expectations, not blanket compatibility guarantees.
Each release should publish tested OS versions, hardware conditions, and
limitations.

## 7. Storage, migrations and reporting

### 7.1 SQLite

Keep SQLite as the default local database. Introduce a migration system
before changing the schema further.

Migrations should:

-   Have sequential, immutable identifiers.
-   Run transactionally where possible.
-   Record the applied migration version.
-   Preserve existing run history.
-   Be tested against both an empty database and a copy of a real
    prior-version database.
-   Include backup guidance for upgrades.

### 7.2 Data retention and privacy

-   Provide clear controls to export and delete local history.
-   Avoid storing credentials in plaintext.
-   Do not store packet payloads by default when metadata is sufficient.
-   Redact secrets and private identifiers from logs and exported
    diagnostics.
-   Explain what each feature stores before enabling long-running
    collection.
-   Keep data local unless the user explicitly initiates an export or
    transfer.

### 7.3 Reports

Prioritize reliable JSON and CSV exports. Add PDF reports after the
result contracts and report templates are stable. Reports should include
the app version, schema version, platform, measurement time, scope, and
limitations.

## 8. Security architecture

Security is a release requirement, not a later enhancement.

### 8.1 LAN dashboard

The LAN mode introduced in the current code is a convenience for
accessing the dashboard from a trusted private network. It currently
uses plain HTTP and has no authentication.

Until authentication and transport security are designed and tested:

-   Keep localhost as the default bind address.
-   Require an explicit opt-in for LAN binding.
-   Restrict accepted clients and Host headers to the intended private
    subnet and address.
-   Display a clear warning when LAN mode starts.
-   Do not expose the service to the public internet.
-   Do not describe LAN mode as encrypted or authenticated.
-   Review browser-origin protections, request validation, and exposure
    of stored data.
-   Document how to stop the service and return to localhost-only mode.

A future remote-access design requires a threat model, authentication,
secure transport, session handling, authorization, and security tests.
It must not be added by simply widening the bind address.

### 8.2 Scanning and network operations

-   Make scan scope visible before execution.
-   Validate targets and reject unsafe or malformed input.
-   Keep scans user-initiated and avoid stealth behavior.
-   Apply sensible timeouts, concurrency limits, and rate limits.
-   Clearly label intrusive or potentially disruptive tests.
-   Require explicit user confirmation for operations that may affect
    network devices or services.

### 8.3 Secrets and cryptography

The custom AES implementation in `netlab/aes.py` must receive an
independent security review before it is relied on for
security-sensitive storage or communications. Prefer well-maintained,
standard cryptographic libraries and protocols when appropriate.

SNMP credentials and authentication/privacy keys must not appear in
logs, error messages, exports, or diagnostic bundles. Secret storage
should use platform-appropriate secure facilities where available.

### 8.4 Supply chain and project security

-   Pin or constrain dependencies deliberately and review updates.
-   Add dependency and vulnerability checks to CI.
-   Publish a `SECURITY.md` with responsible disclosure instructions.
-   Document supported Python and Android toolchain versions.
-   Review third-party licenses and attribution.
-   Keep CI permissions minimal and avoid exposing secrets to untrusted
    pull requests.

## 9. Testing and quality strategy

A green unit-test suite is necessary but not sufficient for a
cross-platform network tool.

### 9.1 Test layers

1.  **Unit tests:** parsing, protocol encoding, calculations,
    validation, scoring and data models.
2.  **Component tests:** feature services with mocked platform adapters.
3.  **Platform integration tests:** actual interface enumeration, Wi-Fi
    scanning, capture availability, permissions and OS-specific
    behavior.
4.  **End-to-end tests:** application startup, UI/API workflows,
    persistence, export and shutdown.
5.  **Hardware validation:** selected physical Wi-Fi adapters, routers,
    Android devices and cellular hardware.
6.  **Upgrade tests:** database migrations and configuration
    preservation between releases.
7.  **Security tests:** request validation, LAN access restrictions,
    secret redaction, upload limits and dependency checks.

### 9.2 CI strategy

Run automated tests on supported Windows and Linux environments. Keep
platform-specific tests clearly marked and report skips with reasons.
Android should have Gradle build, unit tests, and emulator tests,
followed by a documented physical-device test matrix.

CI success must not be presented as proof that every hardware-dependent
feature works on every device.

### 9.3 Release gates

A release candidate should satisfy:

-   Unit and component tests pass.
-   Supported platform builds complete.
-   No known critical security issue remains unresolved.
-   Install, upgrade, and uninstall paths are tested.
-   Core workflows pass end-to-end checks.
-   Capability states are accurate for tested environments.
-   Documentation lists known limitations.
-   Release artifacts are reproducible and checksummed where practical.

## 10. User experience and product behavior

The interface should be approachable for beginners while preserving
professional detail.

-   Use progressive disclosure: clear summaries first, technical detail
    when requested.
-   Explain findings in plain language and include the underlying
    evidence.
-   Show units, measurement method, timestamp, and limitations.
-   Avoid presenting estimates as measurements.
-   Keep a consistent navigation model across desktop and Android.
-   Provide accessible layouts, keyboard navigation on desktop, readable
    contrast, and responsive mobile screens.
-   Do not show controls that cannot work on the current device without
    explaining why. A disabled or unavailable feature should state
    whether it is unsupported, permission-limited, or temporarily
    unavailable.
-   Keep long-running tasks cancellable and show progress and
    partial-result status.

## 11. Migration strategy from the current codebase

Refactoring should proceed in small increments. The first objective is
to create boundaries, not to rename every directory.

  -----------------------------------------------------------------------
  Existing module                     Direction
  ----------------------------------- -----------------------------------
  `common.py`                         Split generic utilities from OS
                                      command execution and platform
                                      detection

  `discovery.py`                      Preserve scan and analysis logic;
                                      move interface and neighbour access
                                      behind adapters

  `perf.py`                           Preserve measurement algorithms;
                                      isolate OS command implementations
                                      and receiver lifecycle

  `wifi.py`                           Keep parsers and channel
                                      calculations in shared code; move
                                      scanning to platform adapters

  `winwlan.py`                        Keep as a Windows-specific adapter

  `mobile.py`                         Preserve reusable
                                      parsing/calculations; replace
                                      Termux-only access with an Android
                                      adapter for the native app

  `pcap.py`                           Preserve offline PCAP/PCAPNG
                                      parsing; isolate live-capture
                                      implementations by platform

  `ieee80211.py`, `wlanframes.py`     Keep protocol and wireless-frame
                                      analysis in the shared core

  `snmp.py`                           Preserve protocol implementation;
                                      separate transport and secret
                                      handling where needed

  `aes.py`                            Review independently; do not expand
                                      security-sensitive use before
                                      review

  `doctor.py`                         Convert checks to capability and
                                      diagnostic services

  `store.py`                          Preserve SQLite; introduce
                                      migrations and stable schema models

  `services.py`                       Shared application service layer
                                      introduced; continue extracting
                                      stable interfaces and test
                                      boundaries

  `server.py`                         Retain as the HTTP transport for
                                      the browser dashboard; preserve
                                      compatibility wrappers while
                                      callers migrate

  `web/app.js`                        Split by feature and shared UI
                                      responsibility without changing
                                      behavior all at once
  -----------------------------------------------------------------------

The first application-service extraction is complete as of `d55d8eb`.
`NetLabServices` now coordinates shared operations, and the HTTP
handlers delegate to it. This does not complete the platform-adapter
migration: feature modules still contain existing platform-specific
integrations, and those should be separated incrementally.
For every extraction:

1.  Add or strengthen tests around the existing behavior.
2.  Define the new interface.
3.  Move or wrap the implementation.
4.  Run tests on the old and new paths.
5.  Update documentation.
6.  Remove the compatibility wrapper only after all callers have
    migrated.

## 12. Roadmap

### Phase 1 --- Stabilize the foundation

**Completed milestone:** the initial framework-independent application
service boundary was extracted and integrated with the existing HTTP
server in commit `d55d8eb`. Service tests and receiver lifecycle tests
were added. The v0.3.0 release and its tag remain unchanged.

The remaining Phase 1 work is still subject to its exit condition:

-   Preserve the current working application.
-   Document supported environments and known limitations.
-   Add a repeatable release checklist.
-   Introduce database migration infrastructure.
-   Review security-sensitive code and LAN-mode boundaries.
-   Improve platform integration test coverage.

**Exit condition:** stable baseline, documented constraints, reliable
upgrade path, and no unresolved critical security issue.

### Phase 2 --- Platform adapters and capabilities

-   Define platform adapter interfaces.
-   Implement and test Windows and Linux adapters for existing features.
-   Create a capability-report model and consistent UI presentation.
-   Separate Termux integration from shared mobile logic.
-   Add per-platform integration tests.

**Exit condition:** features report accurate availability and
limitations, with tested behavior on declared platform configurations.

### Phase 3 --- Desktop productization

-   Continue the working pywebview desktop prototype while testing
    lifecycle, security, accessibility, and platform integration.
-   Develop a desktop frontend that calls application services directly,
    without requiring an HTTP round trip.
-   Modularize the existing web UI while preserving the browser
    dashboard as a supported frontend during migration.
-   Evaluate desktop UI frameworks and select a packaging approach
    only after a working prototype and platform tests.
-   Produce a Windows standalone build.
-   Produce supported Linux packages.
-   Test clean installation, upgrades, permissions, and uninstall.
-   Keep the local-first architecture and localhost default.

**Exit condition:** repeatable desktop builds and installation workflows
for declared supported environments.

### Phase 4 --- Native Android application

-   Select and establish the Android project structure and build
    technology after validating the native application prototype.
-   Build the native application shell and platform-adapted navigation.
-   Implement shared JSON contracts and capability reporting.
-   Integrate Android connectivity, Wi-Fi, and telephony APIs where
    available.
-   Add permission education and graceful degradation.
-   Test on emulators and a representative set of physical devices.

**Exit condition:** a native Android app with documented device/API
requirements and reliable supported workflows.

### Phase 5 --- Professional network engineering features

Prioritize based on user value and feasibility:

-   Continuous monitoring and alerting.
-   Better network topology and device inventory.
-   Advanced Wi-Fi analysis and survey workflows.
-   Cellular measurement and drive-test workflows where Android hardware
    and APIs permit.
-   SNMP monitoring and device health.
-   Advanced packet and flow analysis.
-   Scheduled diagnostics and comparable historical measurements.
-   More detailed, exportable engineering reports.

**Exit condition:** each advanced feature has a clear scope, capability
model, validated measurements, and platform-specific documentation.

### Phase 6 --- Release maturity and community

-   Publish Apache-2.0 license and contribution guidance.
-   Maintain security and support policies.
-   Automate release artifacts and checksums.
-   Publish platform support matrices.
-   Add reproducible build and upgrade validation.
-   Establish issue templates and a documented release process.

**Exit condition:** maintainable public project with repeatable releases
and clear contribution and support expectations.

## 13. Governance and licensing

The intended project license is **Apache License 2.0**. Before declaring
the repository fully licensed, add the canonical license text and review
existing source files, dependencies, assets, and copied snippets for
compatible licensing and required attribution.

Recommended project documents:

-   `LICENSE`
-   `CONTRIBUTING.md`
-   `CODE_OF_CONDUCT.md`
-   `SECURITY.md`
-   `SUPPORT.md`
-   `docs/ARCHITECTURE.md`
-   `docs/PLATFORM_SUPPORT.md`
-   `docs/RELEASING.md`

These documents should describe actual project practice, not
aspirational guarantees.

## 14. Decisions and open questions

The following are architectural decisions for the target direction:

-   Keep the current Python application working while evolving it
    incrementally.
-   Continue using the existing Python networking implementation as
    the initial Windows/Linux application core.
-   Build standalone Windows and Linux desktop applications with a
    platform-adapted hybrid interface.
-   Build Android as a separate native application using Android APIs
    where available; its UI framework and implementation technology
    remain subject to prototype validation.
-   Share versioned data contracts and analysis behavior rather than
    forcing one runtime across all platforms.
-   Use SQLite for local persistence, with schema migrations.
-   Keep the product local-first, open-source, free, and without feature
    paywalls.
-   Treat capability detection and platform limitations as core product
    behavior.
-   Do not expose LAN mode beyond trusted private networks until a
    proper authenticated and encrypted design exists.

The following require validation before implementation choices are
finalized:

1.  Which Windows versions and Linux distributions will be officially
    supported?
2.  Which desktop UI framework and packaging technology best meet the standalone,
    accessibility, security, and maintenance requirements?
3.  Which Android UI framework, implementation technology, minimum SDK
    and target SDK should be selected?
4.  Which specific Wi-Fi and packet-capture capabilities can be
    guaranteed on each platform?
5.  What is the required retention and backup behavior for local
    history?
6.  Which advanced monitoring and reporting features should be
    prioritized first?

These questions should be answered through prototypes, compatibility
tests, and user needs---not assumptions.

## 15. Definition of architectural success

The architecture is successful when:

-   The same core analysis produces consistent results across platforms
    for equivalent input data.
-   Platform-specific limitations are detected and explained accurately.
-   A failure in one adapter does not destabilize unrelated features.
-   The desktop and Android interfaces can evolve independently.
-   Existing user data survives application upgrades.
-   Tests cover algorithms, platform integration, and end-to-end
    workflows.
-   Network operations are scoped, transparent, and secure by default.
-   The project remains maintainable by an open-source community.
-   New features can be added without turning the application into a
    tightly coupled collection of UI, OS, and protocol code.

------------------------------------------------------------------------

**End of Architecture Blueprint v1.1**
