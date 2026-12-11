# NetLab 0.4.0 — Technical Repository Inventory

**Inventory branch:** `planning/netlab-1.0-blueprint`  
**Code baseline:** `0065043aa591a90ec131f2425da45b0e852b8aaf` (NetLab 0.4.0)  
**Inventory document commit:** to be recorded in Git history  
**Scope:** Static inspection of the repository tree and source files. No application code was changed, executed or rebuilt as part of this inventory.

> This is a source-based inventory, not proof of real-device compatibility. Where behavior depends on OS version, drivers, permissions, optional executables or hardware, that limitation is called out.

---

## 1. Repository structure

The inspected branch contains 66 tracked tree entries, including 65 source/document/configuration/test files and the new NetLab 1.0 blueprint. The inventory covers the application modules, UI, packaging, tests and workflow.

### Root and documentation

| Path | Responsibility | Inventory notes |
|---|---|---|
| `README.md` | User setup, feature table, platform limitations, test instructions | Stale release/status statements conflict with 0.4.0 Windows release; update required |
| `CHANGELOG.md` | Version history | Release history; retain as canonical change log |
| `docs/ARCHITECTURE.md` | Current architecture and target architecture | Detailed; contains older commit references and proposed work that should be reconciled |
| `docs/HTTP_TASK_API.md` | HTTP task API usage | Documents current browser/server integration |
| `docs/NETLAB_1.0_BLUEPRINT.md` | Product and technical direction | Planning specification |
| `run.py` | CLI entry point and application startup | Dashboard, desktop, LAN and throughput-server modes |
| `start-windows.bat` | Windows source launcher | Convenience entry point |
| `start-android.sh` | Termux source launcher | Android prototype entry point |
| `.github/workflows/tests.yml` | CI and release validation | Windows/Linux tests, smoke checks and SNMP agent job |
| `packaging/windows/netlab.iss` | Inno Setup installer | Windows x64 install configuration |
| `packaging/windows/netlab.spec` | PyInstaller bundle | Collects web assets and pywebview-related hidden imports |
| `.gitignore`, `.gitattributes` | Repository hygiene | Standard Git configuration |

No `pyproject.toml`, `setup.py`, `requirements.txt`, `Pipfile`, or lockfile was present in the inspected tree. The README describes the browser/server path as Python-standard-library based and pywebview as optional. This means optional runtime tools and packaging dependencies need a formal, versioned dependency/deployment specification as the project grows.

## 2. Python module inventory

### Application lifecycle, environment and storage

| Module | Main public types/functions | Responsibility |
|---|---|---|
| `netlab/__init__.py` | `__version__` | Application version |
| `netlab/environment.py` | `Environment`, `detect_environment()` | Detect Windows, Linux, Android and Termux |
| `netlab/paths.py` | `StoragePaths`, `platform_data_dir()`, `resolve_storage_paths()` | Platform-aware DB/data paths, legacy DB selection and Windows portable storage |
| `netlab/bootstrap.py` | `NetLabApplication`, `create_application()` | Construct and close application dependencies |
| `netlab/desktop.py` | `launch()` | pywebview desktop shell around the local HTTP dashboard |
| `netlab/common.py` | `run()`, `termux()`, `finding()` | Command execution, Termux command wrapper and simple finding helper |
| `netlab/capabilities.py` | `detect()` | On-request platform/device capability assessment |
| `netlab/tool_availability.py` | `TOOL_DEFINITIONS`, `evaluate()` | Pure mapping from capability data to tool availability/navigation |
| `netlab/doctor.py` | `checks()` | Setup check and human-readable environment diagnostics |

### Networking and analysis features

| Module | Main public types/functions | Responsibility |
|---|---|---|
| `netlab/discovery.py` | `local_subnet()`, `scan()`, `analyse()`, ARP/vendor/DNS/port helpers | Local subnet host discovery and device enrichment |
| `netlab/perf.py` | `latency()`, `dns_test()`, `traceroute()`, `throughput()`, `internet_speed()`, `Receiver` | Connectivity/performance tests and TCP throughput receiver |
| `netlab/wifi.py` | parsers, `raw_scan()`, `scan()`, `channel_scores()`, `analyse()` | Wi-Fi scanning, normalization and simplified channel-overlap analysis |
| `netlab/winwlan.py` | WLAN ctypes structures, `interfaces()`, `scan()` | Windows WLAN API integration |
| `netlab/ieee80211.py` | `elements()`, `describe()` | 802.11 information-element parsing and descriptions |
| `netlab/wlanframes.py` | `WlanStats`, radiotap/frame helpers | Wi-Fi frame statistics and findings |
| `netlab/pcap.py` | `read_packets()`, `Analyzer`, `analyse_bytes()`, `can_capture()`, capture functions | PCAP/PCAPNG reading, packet analysis and platform-specific live capture |
| `netlab/mobile.py` | `network_info()`, `cells()`, `signal()`, `location()`, `coverage_sample()`, `counters()`, `usage()` | Termux/Android cellular, location and usage information |
| `netlab/snmp.py` | BER/ASN.1 helpers, `Client`, `V3Client`, `poll()` | SNMP v2c/v3 encoding, polling and interface counters |
| `netlab/aes.py` | AES implementation helpers | AES primitive used by SNMPv3 privacy handling |

### Services, tasks, transport and persistence

| Module | Main public types/functions | Responsibility |
|---|---|---|
| `netlab/services.py` | `NetLabServices` | Shared action registry, workflows, persistence, history, exports and capability access |
| `netlab/tasks.py` | `Task`, `TaskState` | Framework-independent task lifecycle and snapshots |
| `netlab/task_manager.py` | `TaskManager` | Bounded worker queue, task execution, cancellation and shutdown |
| `netlab/server.py` | `actions()`, `make_server()` | HTTP transport, routes, request checks, task API and optional LAN restriction |
| `netlab/store.py` | `Store` | SQLite persistence, run history, known devices and CSV export |
| `netlab/migrations.py` | `migrate()` | SQLite schema migration and version validation |

The current design is a modular monolith. The services layer separates much application workflow from HTTP transport, but domain modules still include operating-system command and platform branching. It is not yet a fully platform-independent core.

## 3. Registered tools and action dispatch

The current UI defines 17 navigation entries (including Overview and History) and 15 diagnostic/action tools in the service registry. The pure availability evaluator retains the full tool catalog and separates main-navigation tools from tools that need setup or are unsupported.

### Service action registry

| Action ID | Implementation | Persistence |
|---|---|---|
| `discovery` | `discovery.scan()` | Saved |
| `latency` | `perf.latency()` | Saved |
| `dns` | `perf.dns_test()` | Saved |
| `traceroute` | `perf.traceroute()` | Saved |
| `throughput` | `perf.throughput()` | Saved |
| `internet` | `perf.internet_speed()`; includes Android network info on Android | Saved |
| `receiver` | Start/stop/status throughput receiver workflow | Transient/not saved |
| `wifi` | `wifi.scan()` | Saved |
| `snmp` | `snmp.poll()` | Saved |
| `capture` | Platform-specific packet capture workflow | Saved result |
| `cellular` | `mobile.signal()` | Saved |
| `coverage_sample` | `mobile.coverage_sample()` | Saved |
| `usage` | `mobile.usage()` using previous usage result | Saved |
| `doctor` | `doctor.checks()` | Saved |

PCAP file analysis is exposed through a separate service operation rather than a normal entry in the action registry. Overview and History are presentation/navigation pages rather than test actions.

### Capability model

The capability detector emits capability records with a status, reason, requirements and limitations. The tool availability evaluator maps these to UI states:
- available
- limited
- needs setup
- unsupported

The tool catalog includes Overview, Devices, Latency, DNS, Traceroute, Speed, SNMP, Packets, Capture, Wi-Fi, Heatmap, Signal, Coverage, Internet speed, Data usage, History and Setup check.

Important implementation detail: the evaluator is deliberately side-effect-free. It consumes detection data and does not itself probe the network or alter configuration.

## 4. HTTP API and runtime modes

### HTTP routes identified

GET routes:
- `/api/tasks`
- `/api/info`
- `/api/capabilities`
- `/api/history`
- `/api/run?id=...`
- `/api/export?kind=...`

POST routes are dispatched by the action/path suffix under `/api/`; the server validates the `X-NetLab: 1` request header and request body length before dispatch. The server also exposes static frontend assets.

The HTTP server uses Python's `ThreadingHTTPServer`. Normal dashboard operation binds to loopback. LAN mode is an explicit opt-in with an allowed-subnet restriction; current server/throughput-server messaging warns that LAN traffic is not encrypted or authenticated. LAN mode should remain disabled by default until a separately designed authenticated and protected remote-access model exists.

### Startup modes

- Default: local HTTP dashboard.
- `--desktop`: pywebview wrapper around the same dashboard and loopback server.
- `--lan`: explicitly expose dashboard to detected private subnet.
- `--throughput-server`: run the TCP throughput receiver, localhost-only by default.
- Windows frozen portable build: marker file selects desktop launch and portable data directory by default.
- Explicit `--db`: overrides the normal database location.

## 5. Frontend and visual assets

| Path | Observed size | Responsibility |
|---|---:|---|
| `netlab/web/index.html` | 25 lines | Minimal HTML shell, sidebar, nav and page mount |
| `netlab/web/app.js` | 1,027 lines | Navigation, forms, charts, tool pages, API client, task polling and rendering |
| `netlab/web/style.css` | 156 lines | Layout, theme and component styling |
| `netlab/web/logo.svg` | 8 lines | Existing compact SVG brand mark |
| `netlab/web/manifest.json` | 4 lines | Minimal standalone web manifest with one SVG icon |

### Current pages

Overview, Devices, Latency, DNS, Traceroute, Speed, SNMP, Packets, Capture, Wi-Fi, Heatmap, Signal, Coverage, Internet speed, Data usage, History and Setup check.

### Frontend observations

- The UI uses plain JavaScript and DOM/SVG helpers; no frontend framework or build system is present in the inspected tree.
- Charts are drawn with SVG; the heatmap uses a canvas.
- The frontend has a custom API helper and task polling/cancellation flow.
- The page/view registry is centralized in `app.js`.
- The file is large enough that feature modules and shared UI components should be extracted incrementally with regression coverage.
- The stylesheet is compact relative to the application and should be reviewed for responsive, accessibility and component-state completeness.
- The current logo and manifest are not yet a complete native multi-platform icon/branding system.

## 6. Data storage and result model

### Current SQLite schema

The current schema version is **1**. It contains one principal table:

```sql
CREATE TABLE runs (
    id INTEGER PRIMARY KEY,
    ts TEXT,
    kind TEXT,
    label TEXT,
    data TEXT
);
```

Each diagnostic result is serialized as JSON in `runs.data`. The store supports:
- Save result by kind, label and data.
- List the latest 500 runs.
- Fetch one run.
- Retrieve previously discovered device identifiers.
- Retrieve latest result of a kind.
- Export rows for a kind to CSV.

The current schema does not have first-class normalized tables for measurements, findings, recommendations, devices, tasks, platform capabilities or Advisor rules. Those are candidate 1.0 data-model additions, not existing schema features.

Migrations use SQLite `PRAGMA user_version`; the current latest schema version is 1. The migration code validates legacy table columns, rejects databases with a newer schema, and applies changes transactionally.

### Storage paths

- Windows: `%LOCALAPPDATA%\NetLab`, with a home-relative fallback if LOCALAPPDATA is absent.
- Linux: absolute `XDG_DATA_HOME/netlab` when configured; otherwise home-relative `.local/share/netlab`.
- Android/Termux: home-relative `.local/share/netlab` under current shared path policy.
- Windows frozen portable mode: `data` beside the executable.
- Explicit `--db` path takes precedence.
- Existing platform/legacy database selection includes a guard when both exist, avoiding silent data migration or overwrite.

## 7. Platform capability and dependency matrix

The matrix below reflects code paths and README statements. It is not a certification of all hardware or distributions.

| Capability | Windows | Linux | Android (current Termux prototype) |
|---|---|---|---|
| Environment detection | Implemented | Implemented | Android/Termux detection |
| Interface/subnet discovery | Implemented | Shared command path | Termux Wi-Fi IP path |
| Host discovery | Shared | Shared | Limited; MAC visibility restricted |
| Ping/latency | ping or TCP fallback | ping or TCP fallback | ping or TCP fallback |
| DNS | System resolver path | System resolver path | System resolver path |
| Traceroute | tracert | traceroute or ping fallback | ping with increasing TTL fallback |
| Wi-Fi scan | Windows WLAN/netsh path; Location setting can matter | NetworkManager/nmcli | Termux:API and Android permissions; scan throttling |
| Channel analysis | Implemented from scan data | Implemented from scan data | Implemented from scan data |
| Cellular signal/cells | Not supported | Not supported | Termux:API; phone/OS dependent |
| Location/coverage | Not supported | Not supported | Termux location provider and permission |
| Data usage | Interface counters where available | Interface counters where available | Often restricted by Android |
| Packet file analysis | Shared parser | Shared parser | Shared parser |
| Live packet capture | Windows pktmon; administrator requirements | Current generic path does not provide live capture; use external capture tools | Ordinary app capture unavailable; PCAPdroid workflow suggested |
| SNMP v2c/v3 | Shared Python implementation | Shared Python implementation | Shared Python implementation |
| Desktop GUI | pywebview/WebView2 Windows packaging | Not yet packaged/validated | Not applicable |
| Native Android UI | Not applicable | Not applicable | Not implemented |

### External tools and runtime requirements found in source/docs

- Python 3.9+ according to README and startup guard.
- Optional pywebview for desktop mode; Windows package checks for Microsoft Edge WebView2 Runtime.
- Windows native WLAN APIs and `netsh`; `pktmon` for live capture.
- Linux NetworkManager/`nmcli` for Wi-Fi scanning; `iputils` for ping; `traceroute` may be used, with ping fallback.
- Android Termux and Termux:API for Wi-Fi/cellular/location commands; location/phone permissions and enabled Location service.
- PCAPdroid is suggested for Android live capture; ordinary Android apps cannot capture arbitrary packets.
- SNMP polling requires a reachable agent and valid credentials.
- Two-device throughput test requires a reachable NetLab receiver on TCP 5301; LAN mode is explicit and currently unauthenticated/unencrypted.
- Internet speed testing contacts Cloudflare's speed-test endpoint, consumes the user's data plan and exposes the user's IP address to that service.
- Optional IEEE OUI database file `oui.csv` for vendor-name lookup.

The Windows PyInstaller spec collects pywebview, pythonnet, clr_loader and related hidden imports. The Inno Setup script packages the Windows x64 app and excludes databases, backups and the portable marker from the installed application.

## 8. Test inventory and CI

### Test modules

| Test file | Main coverage |
|---|---|
| `tests/test_netlab.py` | Core feature behavior, parsers, SNMP codec, pcap, HTTP server/task API, storage and Windows launcher dispatch |
| `tests/test_platforms.py` | Protocol vectors, Windows structures, Linux/Android parsing, network helpers, throughput receiver lifecycle and mobile parsing |
| `tests/test_bootstrap.py` | Application initialization and shutdown cleanup |
| `tests/test_services.py` | Action dispatch, persistence, task behavior, history, exports, capture and PCAP analysis |
| `tests/test_task_manager.py` | Queue bounds, worker concurrency, task lifecycle, cancellation and shutdown |
| `tests/test_tasks.py` | Task state transitions, snapshots and cancellation model |
| `tests/test_store_migrations.py` | Fresh DB, legacy DB, idempotency, newer schema rejection and rollback |
| `tests/test_paths.py` | Windows/Linux/Termux paths, legacy DB choice and portable mode |
| `tests/test_environment.py` | OS and Termux detection |
| `tests/test_tool_availability.py` | Capability-to-tool state mapping and fallbacks |
| `tests/test_windows_detection.py` | WLAN and pktmon capability/permission states |
| `tests/test_desktop.py` | pywebview startup, server readiness and cleanup |
| `tests/test_common.py` | Shared command execution and helper behavior |
| `tests/test_smoke.py` | No separate file; live system checks are in `tests/smoke.py` |

The repository uses Python's built-in `unittest` framework. The historical 0.4.0 release preflight recorded 185 passing tests. This inventory did not execute tests, so it does not claim a new test pass.

### CI workflow

- Push and pull-request workflow.
- Ubuntu and Windows matrix.
- Python 3.9 and 3.13, with Python 3.9 on Ubuntu 22.04.
- Unit tests via `python -m unittest discover -s tests -t . -v`.
- Real system smoke checks via `tests/smoke.py`.
- Optional internet speed check is non-blocking.
- Separate Ubuntu SNMP job installs and launches a real SNMP agent and exercises v2c/v3 cases.
- Tag-triggered release validation checks semantic tag format, package version, main ancestry and dated changelog entry.

### Test gaps to close for 1.0

- Actual Linux distribution/hardware validation and package install/upgrade tests.
- Native Android tests on real devices and supported Android versions.
- More end-to-end tests for capability-denied, partial and unsupported states.
- Frontend interaction, keyboard accessibility, screen-reader and responsive UI tests.
- Stable golden tests for user-facing finding explanations and recommendation rules.
- Privacy/redaction tests for exports and packet capture artifacts.
- Performance and resource-use tests for long scans, captures and history growth.
- Packaging tests for clean install, upgrade, uninstall, rollback and data preservation on every supported platform.

## 9. Current result/finding architecture

The existing code has a lightweight finding helper and multiple modules return `findings` arrays. The UI renders these through shared frontend finding components. The exact shape is currently simple and is not a versioned cross-platform finding contract.

The setup doctor returns rows containing check, status and detail, plus findings. Other modules generate their own findings. This is useful existing groundwork, but severity vocabularies, evidence provenance, confidence, recommendation steps and verification criteria are not yet unified.

### Recommended next technical design

Before adding Advisor behavior:
1. Capture representative real result JSON from every action.
2. Define a versioned normalized result contract without breaking existing consumers.
3. Define a shared finding contract with source evidence and confidence.
4. Define recommendation records with action safety, prerequisites and verification.
5. Add migrations and backward-compatibility tests before persisting new structures.
6. Add rule-engine golden tests from deterministic fixtures.

## 10. Priority findings and engineering risks

### P0 — documentation correctness

- README still says packaged standalone desktop installers and a native Android app have not been released. The Windows 0.4.0 installer/portable ZIP now exist; Android native remains unimplemented.
- README's statement that browser mode is default should be contextualized against the released Windows portable/installer launch behavior.
- README and architecture references should distinguish 0.4.0 release facts from future platform plans.
- Architecture doc status references an older implementation commit; update the current-state baseline while preserving useful historical design rationale.

### P1 — platform and dependency clarity

- Establish supported Linux distribution baseline(s) and validate real hardware/permissions.
- Decide the Linux packaging target(s) only after dependency/runtime analysis.
- Formalize optional system dependency detection and installation guidance.
- Create a real Android native prototype and a capability/permission matrix before advertising native Android support.

### P1 — analysis and data model

- Normalize findings and evidence across feature modules.
- Add explicit confidence and limitations to interpretations.
- Separate performance health, connectivity health and security posture.
- Define score methodology before presenting any aggregate score.
- Plan SQLite schema evolution with data-preserving migrations.

### P1 — UI maintainability and accessibility

- Split the 1,027-line frontend into feature modules and shared components in small, testable increments.
- Audit CSS responsive behavior, focus states, contrast and reduced-motion behavior.
- Add keyboard and assistive-technology tests.
- Design empty, loading, partial, permission-required, unsupported and error states.

### P1 — security and privacy

- Review LAN mode and throughput receiver threat boundaries; current warnings correctly state no encryption/authentication.
- Review request size limits, task queue limits and HTTP worker limits against expected use.
- Redact credentials and sensitive identifiers from logs/reports.
- Define PCAP retention, redaction and sharing warnings.
- Add scan scope confirmation and safe defaults to any new discovery/security features.

## 11. Suggested implementation sequence after inventory

1. Correct README and architecture documentation to match the actual 0.4.0 release.
2. Add a feature/capability registry with explicit OS, permission, dependency and limitation metadata.
3. Capture fixture data for every current action and define normalized result/finding contracts.
4. Design the Advisor rules and recommendation schema before UI implementation.
5. Build design tokens and component prototypes; approve logo/icon direction visually.
6. Split frontend modules while preserving existing behavior and API compatibility.
7. Validate Linux on the chosen distribution/hardware baseline and establish packaging.
8. Prototype native Android architecture and validate API/permission constraints on real devices.
9. Add platform-specific acceptance tests and release gates.

---

## Appendix A — Source paths inspected

`README.md`, `CHANGELOG.md`, `docs/ARCHITECTURE.md`, `docs/HTTP_TASK_API.md`, `run.py`, `netlab/__init__.py`, `netlab/aes.py`, `netlab/bootstrap.py`, `netlab/capabilities.py`, `netlab/common.py`, `netlab/desktop.py`, `netlab/discovery.py`, `netlab/doctor.py`, `netlab/environment.py`, `netlab/ieee80211.py`, `netlab/migrations.py`, `netlab/mobile.py`, `netlab/paths.py`, `netlab/pcap.py`, `netlab/perf.py`, `netlab/server.py`, `netlab/services.py`, `netlab/snmp.py`, `netlab/store.py`, `netlab/task_manager.py`, `netlab/tasks.py`, `netlab/tool_availability.py`, `netlab/wifi.py`, `netlab/winwlan.py`, `netlab/wlanframes.py`, `netlab/web/index.html`, `netlab/web/app.js`, `netlab/web/style.css`, `netlab/web/logo.svg`, `netlab/web/manifest.json`, `packaging/windows/netlab.iss`, `packaging/windows/netlab.spec`, `.github/workflows/tests.yml`, `start-windows.bat`, `start-android.sh`, and the test modules listed above.
