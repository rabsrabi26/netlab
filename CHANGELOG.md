# Changelog

All notable changes are listed here. Format follows [Keep a Changelog](https://keepachangelog.com).

## [Unreleased]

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
