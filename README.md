# <img src="netlab/web/logo.svg" width="36" alt=""> NetLab

A free network analyzer for wired and Wi-Fi work. Python standard library only: no pip packages,
no licence keys. The dashboard runs in your browser and listens only on your own device.

**Scan and test only networks you own or have written permission to assess.**

## Start

Needs Python 3.9 or newer. Clone this repository (or download a release), then open a terminal in the `netlab` folder.

    git clone https://github.com/rabsrabi26/netlab.git

| System | Steps |
|---|---|
| Windows | Install Python from python.org, then `py run.py` |
| Linux | `python3 run.py` (Wi-Fi needs NetworkManager; ping needs `iputils`) |
| Android | Install **Termux** and the **Termux:API** app (both from F-Droid). In Termux: `pkg install python termux-api`, allow Location for Termux:API, then `python run.py` |

Open http://127.0.0.1:8765 if the browser does not open by itself.

## Features and platform limits

| Feature | Windows | Linux | Android (Termux) |
|---|---|---|---|
| Device discovery | yes | yes | IP and ports; MAC addresses usually blocked |
| Latency, jitter, loss, DNS | yes | yes | yes |
| Throughput between two NetLab devices | yes | yes | yes |
| Wi-Fi scan and channel advice | yes, dBm estimated | yes, dBm estimated | yes, reported dBm |
| Heatmap survey | see note | yes | yes (best for walking around) |
| Analyze pcap/pcapng | yes | yes | yes |
| Live capture | use pktmon | `sudo python3 run.py` | use PCAPdroid |
| SNMP v2c interface monitor | yes | yes | yes |

### Capturing on Windows (built-in pktmon, administrator terminal)

    pktmon start --capture --comp nics --pkt-size 0
    pktmon stop
    pktmon etl2pcap PktMon.etl --out capture.pcapng

Then open `capture.pcapng` in the **Packets** tab.

### Notes

- **Windows Wi-Fi scans** come from `netsh`, which can return cached results and English labels are
  assumed. Windows 11 needs Location services on. For surveys, prefer Android or Linux.
- **Android** may limit how often apps can scan Wi-Fi. If values do not change, wait and retry.
- **Speed test:** on the far device run `python run.py --throughput-server` (TCP 5301; allow it in the
  firewall). It measures one TCP stream, so compare with iperf3 before publishing figures.
- **Vendor names:** download `oui.csv` from the IEEE registration authority and put it next to `run.py`.
- Running with `sudo` makes the database and captures root-owned. Use it only when capturing.

## Research use

Every run is saved with time and your label in `netlab.db` (SQLite). **History** exports CSV per test type.

Methods, to state in your write-up:
- Jitter: mean absolute difference between consecutive successful probes.
- p95: nearest-rank percentile of successful probes.
- Ping probes are sent one at a time, about 0.2 s plus process start-up apart.
- TCP latency: time to complete the TCP connection (includes name lookup if you give a host name).
- Channel score: sum over nearby APs of received power (linear) x spectral overlap. A simplified model;
  it ignores airtime use and non-Wi-Fi interference.
- Retransmissions: data segments that do not advance the highest sequence number. Includes reordering.
- Heatmap: inverse-distance-squared interpolation between your measured points.

Captures and the database can contain private data. Anonymize before sharing.

## Not in this version

Monitor mode, 802.11 frame analysis, airtime utilization, spectrum analysis (needs special hardware),
SNMPv3, traceroute, PDF reports, and a native Android app.

## Tests

    python3 -m unittest discover -s tests -t .

## Version control

- **Versions** follow [Semantic Versioning](https://semver.org): `MAJOR.MINOR.PATCH`. While below 1.0.0,
  a MINOR release may contain breaking changes. The number lives in `netlab/__init__.py`.
- **`main`** holds working code. Make each change on a short branch such as `feature/traceroute` or
  `fix/netsh-parser`, then merge it through a pull request.
- **Changes** are noted under *Unreleased* in [CHANGELOG.md](CHANGELOG.md).
- **Releases** are annotated tags (`vX.Y.Z`).

To release, for example 0.2.0:

1. Set `__version__` in `netlab/__init__.py`.
2. In `CHANGELOG.md`, rename *Unreleased* to the version and date, and add a new empty *Unreleased*.
3. Run the tests, commit, and merge into `main`.
4. Tag and push:

       git switch main && git pull
       git tag -a v0.2.0 -m "NetLab 0.2.0"
       git push origin v0.2.0

For research, record the version (`python run.py --version`) alongside your results.
