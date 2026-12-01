#!/data/data/com.termux/files/usr/bin/sh
# Installs what NetLab needs in Termux (first run only), then starts it.
cd "$(dirname "$0")" || exit 1
command -v python >/dev/null || pkg install -y python
command -v termux-wifi-scaninfo >/dev/null || pkg install -y termux-api
command -v termux-wake-lock >/dev/null && termux-wake-lock
exec python run.py "$@"
