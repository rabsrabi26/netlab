#!/usr/bin/env python3
"""NetLab: free network analyzer.   python run.py            (dashboard)
                                    python run.py --throughput-server"""
import argparse, os, shutil, subprocess, sys, webbrowser
if sys.version_info < (3, 9):
    sys.exit("NetLab needs Python 3.9 or newer.")
from netlab import __version__, perf, server, discovery

ap = argparse.ArgumentParser(description="NetLab network analyzer")
ap.add_argument("--version", action="version", version=f"NetLab {__version__}")
ap.add_argument("--port", type=int, default=8765)
ap.add_argument("--db", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "netlab.db"))
ap.add_argument("--no-browser", action="store_true")
ap.add_argument("--lan", action="store_true",
                help="allow dashboard access from devices on the detected private LAN (trusted networks only)")
ap.add_argument("--throughput-server", action="store_true", help="act as the far end of a speed test (TCP 5301)")
args = ap.parse_args()
try:
    if args.throughput_server:
        print("Throughput server on TCP 5301. Use only on a trusted network. Ctrl+C to stop.")
        perf.serve_throughput()
    else:
        host = "127.0.0.1"
        subnet = None
        if args.lan:
            info = discovery.local_subnet()
            host, subnet = info.get("ip"), info.get("subnet")
            if not host or not subnet:
                sys.exit(info.get("subnet_note") or
                         "Cannot enable LAN mode: the active private IPv4 address and subnet are unavailable.")
            print(f"LAN mode enabled for {subnet}. Only devices on this trusted subnet can access NetLab.")
        try:
            srv = server.make_server(args.port, args.db, host=host, allowed_network=subnet)
        except (OSError, ValueError) as e:
            sys.exit(f"Cannot start dashboard on {host}:{args.port} ({e}).\n"
                     f"NetLab may already be running: close that window first, "
                     f"or start with:  python run.py --port {args.port + 1}")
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
