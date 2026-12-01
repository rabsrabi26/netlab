#!/usr/bin/env python3
"""NetLab: free network analyzer.   python run.py            (dashboard)
                                    python run.py --throughput-server"""
import argparse, os, shutil, subprocess, sys, webbrowser
if sys.version_info < (3, 9):
    sys.exit("NetLab needs Python 3.9 or newer.")
from netlab import __version__, perf, server

ap = argparse.ArgumentParser(description="NetLab network analyzer")
ap.add_argument("--version", action="version", version=f"NetLab {__version__}")
ap.add_argument("--port", type=int, default=8765)
ap.add_argument("--db", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "netlab.db"))
ap.add_argument("--no-browser", action="store_true")
ap.add_argument("--throughput-server", action="store_true", help="act as the far end of a speed test (TCP 5301)")
args = ap.parse_args()
try:
    if args.throughput_server:
        print("Throughput server on TCP 5301. Use only on a trusted network. Ctrl+C to stop.")
        perf.serve_throughput()
    else:
        try:
            srv = server.make_server(args.port, args.db)
        except OSError as e:
            sys.exit(f"Cannot use port {args.port} ({e}).\nNetLab may already be running: close that window first, "
                     f"or start with:  python run.py --port {args.port + 1}")
        url = f"http://127.0.0.1:{args.port}"
        print(f"NetLab is running at {url}  (Ctrl+C to stop)")
        if not args.no_browser:
            if shutil.which("termux-open-url"):
                subprocess.Popen(["termux-open-url", url])
            else:
                webbrowser.open(url)
        srv.serve_forever()
except KeyboardInterrupt:
    pass
