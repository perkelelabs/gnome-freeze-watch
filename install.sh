#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
BIN_DST="$HOME/.local/bin/gnome-freeze-watch"
UNIT_DIR="$HOME/.config/systemd/user"

if [[ $# -ge 1 && -x "$1" ]]; then
    mkdir -p "$HOME/.local/bin"
    if [[ "$(realpath "$1")" != "$(realpath -m "$BIN_DST")" ]]; then
        install -m 0755 "$1" "$BIN_DST"
    fi
else
    "$ROOT/scripts/build.sh" "$BIN_DST"
fi

echo "==> Installing systemd --user service"
systemctl --user stop gnome-freeze-watch.service 2>/dev/null || true
systemctl --user reset-failed gnome-freeze-watch.service 2>/dev/null || true

mkdir -p "$UNIT_DIR"
install -m 0644 "$ROOT/systemd/gnome-freeze-watch.service" "$UNIT_DIR/gnome-freeze-watch.service"
systemctl --user daemon-reload
systemctl --user enable gnome-freeze-watch.service
systemctl --user restart gnome-freeze-watch.service

echo ""
echo "Installed and started gnome-freeze-watch.service"
"$BIN_DST" status || true
