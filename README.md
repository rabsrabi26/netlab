# <img src="netlab/web/logo.svg" width="36" alt=""> NetLab

A free network analyzer for wired and Wi-Fi work. Browser mode uses only the Python standard
library; no pip packages are required. Optional desktop mode uses pywebview. No licence keys.
The dashboard runs locally and listens only on your own device.

**Scan and test only networks you own or have written permission to assess.**

## Project direction

NetLab is evolving toward free, open-source, standalone applications
for Windows, Linux and Android. The long-term goal is a local-first
network toolkit that does not require a browser, Termux, a cloud account
or a mandatory online service to operate.

The intended interface follows a **hybrid design**: NetLab will retain
consistent branding, terminology, colors and workflows while adapting
its controls and navigation to each platform's conventions. Desktop
interfaces will support desktop workflows; Android will use
touch-friendly layouts and native platform permissions and APIs.

**Current status:** the browser dashboard remains the default interface.
An optional Windows desktop prototype is available through pywebview;
it opens the existing dashboard in a desktop window. Windows and Linux
can also start NetLab through Python; Android currently uses Termux and
Termux:API. Packaged desktop installers and a native Android application
have not yet been released.

The application is being separated into reusable services so future
frontends can use the same networking operations and local data without
depending on the browser or HTTP server. See
[the architecture blueprint](docs/ARCHITECTURE.md) for the migration
plan and current implementation boundaries.

For background execution, task status and cancellation, see the [HTTP Task API guide](docs/HTTP_TASK_API.md).

## Start

Needs Python 3.9 or newer. Clone this repository (or download a release), then open the `netlab` folder.

    git clone https://github.com/rabsrabi26/netlab.git

| System | Steps |
|---|---|
| Windows | Install Python from python.org, then double-click `start-windows.bat`. For live capture, right-click it and choose **Run as administrator** |
| Linux | `python3 run.py` (Wi-Fi needs NetworkManager; ping needs `iputils`) |
| Android | Install **Termux** and the **Termux:API** app, both from F-Droid. Give Termux:API the **Location** and **Phone** permissions and turn Location on. In Termux, in the netlab folder: `sh start-android.sh` |

Open http://127.0.0.1:8765 if the browser does not open by itself. In Chrome on Android, *Add to Home screen*
gives NetLab its own icon (Termux must still be running).

**Optional Windows desktop prototype:** install pywebview in the same Python environment
used to run NetLab, then launch the desktop window:

    python -m pip install pywebview
    python run.py --desktop

The Windows prototype uses Microsoft Edge WebView2 and has been tested with
Python 3.15.2, pywebview 6.2.1 and the WebView2 runtime. Other platform and
version combinations have not yet been validated. Desktop mode uses a
dynamically assigned localhost-only port; it cannot be combined with `--lan`.
The regular browser mode remains available without pywebview.

**Something not working?** Open **Setup check** in the dashboard. It tests this device, says how to fix
each problem and gives a report you can copy.

## Features and platform limits

| Feature | Windows | Linux | Android (Termux) |
|---|---|---|---|
| Device discovery | yes | yes | IP and ports; MAC addresses usually blocked |
| Latency, jitter, loss, DNS, traceroute | yes | yes | yes |
| Speed test between two NetLab devices | yes | yes | yes |
| Internet speed test | yes | yes | yes |
| Wi-Fi scan and channel advice | yes, reported dBm | yes, dBm estimated | yes, reported dBm |
| Heatmap survey | yes | yes | yes (scan throttling applies) |
| Mobile signal and coverage walk | no | no | yes |
| Data usage counters | yes | yes | usually blocked by Android |
| Analyze pcap/pcapng, including Wi-Fi frames | yes | yes | yes |
| Live capture | administrator (pktmon) | `sudo python3 run.py` | use PCAPdroid |
| SNMP v2c and v3 interface monitor | yes | yes | yes |
| Printable report (save as PDF) | yes | yes | yes |

## Mobile data

- **Signal** shows network type, RSRP, RSRQ, SINR and cells in range. What appears depends on the phone and
  the Termux:API version; missing values are shown as *Not reported*.
- **Coverage** records signal against location while you move. Keep the screen on and Termux running.
  Export CSV from History, or GeoJSON from the page for QGIS and similar tools.
- **Internet speed** sends traffic to `speed.cloudflare.com` and **uses your data plan**, up to about the
  limit you set. Cloudflare sees your IP address.
- NetLab does not store IMEI, SIM serial or subscriber numbers. Cell IDs and locations are saved; treat them as private.

## Notes

- **Windows Wi-Fi** needs Location services on, including access for desktop apps.
- **Android Wi-Fi** scans are throttled. For surveys, turn off *Wi-Fi scan throttling* in Developer options.
- **Speed test between devices:** on the far device choose **Speed > Start receiver** (or run
  `python run.py --throughput-server`) and allow TCP 5301 through its firewall.
- **Wi-Fi frame analysis** reads captures made in monitor mode (802.11 or radiotap). NetLab does not switch
  your adapter into monitor mode.
- **SNMPv3** supports MD5, SHA-1 and SHA-256 authentication and AES-128 privacy. DES and AES-192/256 are not supported.
- **Vendor names:** download `oui.csv` from the IEEE registration authority and put it next to `run.py`.
- Running with `sudo` or as administrator makes new files owned by that account. Use it only when capturing.

## Research use

Every run is saved with time and your label in `netlab.db` (SQLite). **History** exports CSV per test type.

Methods, to state in your write-up:
- Jitter: mean absolute difference between consecutive successful probes.
- p95: nearest-rank percentile of successful probes.
- Ping probes are sent one at a time, about 0.2 s plus process start-up apart.
- Traceroute on Android uses ping with a growing TTL; hop times include process start-up overhead.
- Internet speed uses a single connection, so it can read lower than multi-stream tools.
- TCP latency: time to complete the TCP connection (includes name lookup if you give a host name).
- Channel score: sum over nearby APs of received power (linear) x spectral overlap. A simplified model;
  it ignores airtime use and non-Wi-Fi interference.
- Retransmissions: data segments that do not advance the highest sequence number. Includes reordering.
- Heatmap: inverse-distance-squared interpolation between your measured points.

Captures and the database can contain private data. Anonymize before sharing.

## Not included

Switching adapters into monitor mode, airtime utilization and spectrum analysis
(which requires special radio hardware) are not provided as general capabilities.
Packaged standalone desktop applications and a native Android application are not
available yet; see the project direction and architecture roadmap above.

## Tests

    python3 -m unittest discover -s tests -t .
    python3 tests/smoke.py        # uses this machine's real ping, traceroute and counters

GitHub runs both on Linux and Windows for every push (`.github/workflows/tests.yml`).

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
