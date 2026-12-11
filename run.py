#!/usr/bin/env python3
"""NetLab: free network analyzer.   python run.py            (dashboard)
                                    python run.py --throughput-server"""
import argparse, os, shutil, subprocess, sys, webbrowser
if sys.version_info < (3, 9):
    sys.exit("NetLab needs Python 3.9 or newer.")
from netlab import __version__, perf, server, discovery
from netlab.paths import resolve_storage_paths

ap = argparse.ArgumentParser(description="NetLab network analyzer")
ap.add_argument("--version", action="version", version=f"NetLab {__version__}")
ap.add_argument("--port", type=int, default=8765)
ap.add_argument("--db", default=None, help="database file path (default: discover existing data or use the platform data directory)")
ap.add_argument("--no-browser", action="store_true")
ap.add_argument("--desktop", action="store_true",
                help="launch the dashboard in a desktop window (requires pywebview)")
ap.add_argument("--lan", action="store_true",
                help="allow dashboard and throughput-server access from the detected private LAN (trusted networks only)")
ap.add_argument("--throughput-server", action="store_true", help="act as the far end of a speed test (TCP 5301)")
args = ap.parse_args()

# Portable frozen Windows builds open the native desktop interface by default.
portable_marker = os.path.join(
    os.path.dirname(os.path.abspath(sys.executable)),
    "netlab.portable",
)
if (
    getattr(sys, "frozen", False)
    and sys.platform == "win32"
    and os.path.isfile(portable_marker)
    and not args.lan
    and not args.throughput_server
):
    args.desktop = True


if args.desktop and args.lan:
    ap.error("--desktop cannot be combined with --lan; desktop mode is localhost-only.")
if args.desktop and args.throughput_server:
    ap.error("--desktop cannot be combined with --throughput-server.")

if args.desktop:
    from netlab.desktop import launch
    try:
        launch(db_path=args.db)
    except KeyboardInterrupt:
        pass
    sys.exit(0)

try:
    host = "127.0.0.1"
    subnet = None

    if args.lan:
        info = discovery.local_subnet()
        host, subnet = info.get("ip"), info.get("subnet")
        if not host or not subnet:
            sys.exit(info.get("subnet_note") or
                     "Cannot enable LAN mode: the active private IPv4 address and subnet are unavailable.")

    if args.throughput_server:
        if args.lan:
            print(
                f"Throughput server enabled for {subnet}. "
                "Only devices on this trusted subnet can connect. "
                "Traffic is not encrypted or authenticated."
            )
        else:
            print(
                "Throughput server is listening on localhost only. "
                "Use --lan only on a trusted private network. Ctrl+C to stop."
            )

        perf.serve_throughput(host=host, allowed_network=subnet)

    else:
        if args.lan:
            print(
                f"LAN mode enabled for {subnet}. "
                "Only devices on this trusted subnet can access NetLab. "
                "Traffic is not encrypted or authenticated."
            )

        try:
            storage = resolve_storage_paths(
                os.path.dirname(os.path.abspath(__file__)),
                db_override=args.db,
            )
            srv = server.make_server(
                args.port, storage.db_path,
                host=host,
                allowed_network=subnet,
                data_dir=storage.data_dir,
            )
        except (OSError, ValueError) as e:
            sys.exit(
                f"Cannot start dashboard on {host}:{args.port} ({e}).\n"
                f"NetLab may already be running: close that window first, "
                f"or start with:  python run.py --port {args.port + 1}"
            )

        url = f"http://{host}:{args.port}"
        print(f"NetLab is running at {url}  (Ctrl+C to stop)")
        if not args.no_browser:
            if shutil.which("termux-open-url"):
                subprocess.Popen(["termux-open-url", url])
            else:
                webbrowser.open(url)
        srv.serve_forever()

except KeyboardInterrupt:
    pass
