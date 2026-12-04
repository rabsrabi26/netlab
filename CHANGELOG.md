# Changelog

All notable changes are listed here. Format follows [Keep a Changelog](https://keepachangelog.com).

## [Unreleased]

### Added
- Introduced `NetLabServices`, a UI- and HTTP-independent application service layer for shared NetLab workflows.
- Added service-layer tests for action dispatch, persistence, receiver operations, history, exports, and delegated analysis.

### Changed
- HTTP handlers now delegate application workflows to the shared service layer while preserving the existing browser dashboard and compatibility interfaces.

### Fixed
- Hardened receiver startup and shutdown, including bind failures, startup timeouts, concurrent starts, repeated stops, and automatic expiry cleanup.

## [0.3.0] - 2026-12-05

### Added
- Platform capability detection and a device capabilities panel.
- Secure local network dashboard mode.
- Transactional SQLite schema migrations.
- Expanded SNMPv3 authentication and privacy support.

### Security
- Hardened HTTP server request handling and resource limits.
- Restricted LAN throughput receiver access to the configured trusted subnet.
- Hardened SNMP BER parsing, response validation, and UDP peer filtering.
- Improved SNMPv3 authentication, privacy, engine identity, and response identifier validation.
- Bounded reverse DNS lookups to prevent slow hostname resolution from delaying discovery.

### Fixed
- Improved receiver lifecycle handling when stopping with active clients.
- Improved reliability of SNMP discovery and error handling.
- Corrected the SNMPv3 smoke test to accept silent authentication rejection by real agents.

## [0.2.1] - 2026-12-04

### Fixed (phone test)
- Clear instructions when Termux:API is the Google Play placeholder.
- Long text in findings no longer pushes the page wider than a phone screen.

### Added
- Mobile pages: cellular signal, GPS coverage walk, internet speed test and data usage.
- Traceroute, SNMPv3, 802.11 monitor-mode capture analysis and printable reports.
- Live capture on Windows through pktmon.
- Setup check page, speed test receiver button, start scripts and home-screen manifest.
- Automated tests on Linux and Windows through GitHub Actions.

### Fixed
- Throughput receiver binds to the detected LAN interface, limits concurrent clients and transfer size, and closes active connections when stopped.
- Windows: speed test receiver failing on socket reads; a second NetLab could share the same port;
  Wi-Fi scan now requests a fresh scan with real dBm and no longer depends on English output.
- Devices that ignore ping are also looked for over TCP; subnet detection now uses the actual interface prefix and never guesses a network.
- Android: no scan of the mobile carrier network when Wi-Fi is off; clearer Termux:API errors.
- Clearer errors for refused SNMP and speed test connections.
- Heatmap lists visible networks and matches names regardless of letter case.
- Invisible button label on empty overview.

## [0.2.0] - 2026-12-01

### Added
- NetLab logo, icons and a sidebar grouped into wired, wireless and research data.
- Overview page with a map of discovered devices and the latest results.
- Charts for latency, DNS, speed, Wi-Fi spectrum, channel interference, traffic and protocols.
- Device and interface cards, drag-and-drop file upload, light and dark themes, phone layout.

### Changed
- The heatmap uses one blue scale (darker is stronger) instead of red to green.
- Dashboard split into HTML, CSS and JavaScript files, served with a Content-Security-Policy.
- The average rate of a capture keeps more decimal places.

## [0.1.0] - 2026-12-01

### Added
- Browser dashboard that listens on the local device only.
- Device discovery with new-device and open Telnet/FTP warnings.
- Latency, jitter, loss, DNS timing and a TCP throughput test.
- Wi-Fi scan, channel recommendation and floor-plan heatmap.
- pcap/pcapng analysis, and live capture on Linux.
- Read-only SNMP v2c interface monitor.
- SQLite run history with CSV export.
