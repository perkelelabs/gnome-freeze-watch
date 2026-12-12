# gnome-freeze-watch

Zero-dependency Rust watchdog daemon that monitors GNOME Shell responsiveness over the session D-Bus and tracks the `KMS thread` kernel wait state, writing diagnostic reports and sending local Unix mail on stalls.

## Architecture

- **D-Bus Ping loop (`src/dbus.rs`):** Pure-`std` D-Bus wire-protocol client over `UnixStream` (`AUTH EXTERNAL` + `Hello` + `org.freedesktop.DBus.Peer.Ping` to `org.gnome.Shell`). Measures round-trip latency without external libraries or subprocess forks.
- **Sampler & KMS watchdog (`src/procfs.rs`, `src/state.rs`):** Reads `/proc/<pid>/task/<tid>/{stat,wchan}`, cgroup v2 `memory.{current,swap.current,min,low,stat,pressure}`, `cpu.pressure`, `io.pressure`, and Intel `xe` GPU frequencies. Captures 50 ms burst samples during stalls and detects `KMS thread` blocks in `D` state or non-idle kernel waits.
- **Diagnostics & local mail (`src/mail.rs`):** Infers a cause hint (`memory-reclaim`, `zram-swapin`, `main-thread-cpu`, `kernel-wait(...)`, or `unknown`), appends full details (including the last 20 s of `journalctl`) to `~/.local/state/gnome-freeze-watch/watch.log`, and sends local mail via `/usr/bin/mail` with a configurable cooldown.

## Defaults

- Stall threshold: `500 ms`
- D-Bus poll interval: `250 ms`
- Burst sampling: every `50 ms` once a ping exceeds `200 ms` (up to `40` samples)
- Mail cooldown: `60 s`
- Recipient: `$USER` (fallback `mpa`)
- Log file: `~/.local/state/gnome-freeze-watch/watch.log`

## Usage

```bash
gnome-freeze-watch status
gnome-freeze-watch test-mail --dry-run
gnome-freeze-watch run [--threshold-ms 500] [--poll-ms 250] [--cooldown 60] [--to mpa] [--log PATH] [--dry-run]
```

## Build and install (Podman)

```bash
./scripts/build.sh
./install.sh
```

Builds, formatting checks, `clippy`, and unit tests run inside `localhost/lnxmaster-builder:f45` with Podman named volumes (`gnome-freeze-watch-cargo-home` and `gnome-freeze-watch-target`), leaving no `target/` directory on the host.
