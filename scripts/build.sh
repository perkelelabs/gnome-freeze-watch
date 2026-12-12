#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT_BIN="${1:-$HOME/.local/bin/gnome-freeze-watch}"
IMAGE="${GNOME_FREEZE_WATCH_IMAGE:-localhost/lnxmaster-builder:f45}"

mkdir -p "$(dirname "$OUT_BIN")"

echo "==> Running fmt, clippy, tests, and release build in Podman ($IMAGE)"
podman run --rm \
    -v "$ROOT:/src:Z" \
    -v gnome-freeze-watch-cargo-home:/cargo:z \
    -v gnome-freeze-watch-target:/target:z \
    -e CARGO_HOME=/cargo \
    -e CARGO_TARGET_DIR=/target \
    -w /src \
    "$IMAGE" \
    sh -ec '
        cargo fmt --check
        cargo clippy --all-targets -- -D warnings
        cargo test
        cargo build --release
    '

# Copy binary out atomically via a lightweight read from the named target volume
podman run --rm \
    -v gnome-freeze-watch-target:/target:ro \
    -v "$(dirname "$OUT_BIN"):/out:z" \
    "$IMAGE" \
    sh -ec "install -m 0755 /target/release/gnome-freeze-watch /out/.gnome-freeze-watch.new && mv /out/.gnome-freeze-watch.new /out/$(basename "$OUT_BIN")"

echo "==> Built binary at $OUT_BIN"
