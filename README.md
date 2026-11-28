# AegisWOL Client Rust

**English** | [简体中文](README.zh-CN.md)

Lightweight, static, zero-wall-clock **AegisWOL** device client written in pure Rust for **OpenWrt**, **Xiaomi MiWiFi (XiaoQiang)**, and **Debian** across **ARM32**, **ARM64**, and **x64**.

---

## Support Matrix (OS × Arch)

| OS \ Arch | `arm32` | `arm64` | `x64` | Output Artifacts |
|---|---|---|---|---|
| **`openwrt`** | `armv7-unknown-linux-musleabi` | `aarch64-unknown-linux-musl` | `x86_64-unknown-linux-musl` | `.tar.gz` bundle (procd + UCI + SDK Makefile) |
| **`miwifi`** | `armv7-unknown-linux-musleabi` | `aarch64-unknown-linux-musl` | *N/A* | `.tar.gz` bundle (self-contained `/data/aegiswol`) |
| **`debian`** | `armv7-unknown-linux-musleabihf` (`armhf`) | `aarch64-unknown-linux-musl` (`arm64`) | `x86_64-unknown-linux-musl` (`amd64`) | `.deb` package + `.tar.gz` bundle (hardened systemd) |

---

## Quick Start

### 1. OpenWrt

Extract `aegiswol-client-<ver>-openwrt-<arch>.tar.gz` on the router and run:

```sh
sh install.sh
```

Configure `/etc/aegiswol/psk` (`chmod 0600`) and `/etc/config/aegiswol`, then enable via `procd`:

```sh
printf '%s\n' '<32_BYTE_BASE64_PSK>' > /etc/aegiswol/psk
chmod 0600 /etc/aegiswol/psk

uci set aegiswol.main.enabled='1'
uci set aegiswol.main.server_url='https://wol.example.com'
uci set aegiswol.main.client_id='home-router-01'
uci set aegiswol.main.interface='br-lan'
uci commit aegiswol

/etc/init.d/aegiswol enable
/etc/init.d/aegiswol start
logread -e aegiswol
```

### 2. Xiaomi MiWiFi (XiaoQiang)

Extract `aegiswol-client-<ver>-miwifi-<arch>.tar.gz` under `/tmp` on the router and run:

```sh
sh install.sh
vi /data/aegiswol/client.conf
/data/aegiswol/aegiswol.sh check
/data/aegiswol/aegiswol.sh start
/data/aegiswol/aegiswol.sh status
/data/aegiswol/aegiswol.sh enable   # persist across reboots via UCI firewall hook
```

See [`packaging/miwifi/README.md`](packaging/miwifi/README.md) for MiWiFi-specific notes and uninstall instructions.

### 3. Debian

Install the `.deb` package (recommended):

```sh
sudo dpkg -i aegiswol-client_<ver>_<amd64|arm64|armhf>.deb
sudoedit /etc/aegiswol/client.conf
sudo -u aegiswol /usr/bin/aegiswol-client check-config --config /etc/aegiswol/client.conf
sudo systemctl enable --now aegiswol-client.service
sudo journalctl -u aegiswol-client.service -f
```

Or extract `aegiswol-client-<ver>-debian-<arch>.tar.gz` and run `sudo sh install.sh`.
The systemd unit runs as unprivileged user `aegiswol` with `CAP_NET_RAW` (so `interface = ...` / `SO_BINDTODEVICE` works without root) and `ProtectSystem=strict`.

---

## CLI Quick Reference

```sh
# Validate configuration & permissions
aegiswol-client check-config --config /etc/aegiswol/client.conf

# Run daemon in foreground
aegiswol-client run --config /etc/aegiswol/client.conf

# Inspect server SPKI SHA-256 pin for tls_verify=pin
aegiswol-client tls-pin https://wol.example.com

# One-shot LAN Wake-on-LAN test
aegiswol-client wake --mac aa:bb:cc:dd:ee:ff --broadcast 192.168.1.255 --port 9 --interface br-lan

# Show version, Git revision, target triple, and TLS support
aegiswol-client version
```

---

## Highlights

- **100% Pure Rust, Static musl Binaries**: Zero C/C++ runtime or cross-compiler dependencies (`rust-lld` + `musl` static linking). Runs on OpenWrt 18.06–24.10+, MiWiFi, and Debian/Ubuntu with zero shared library dependencies.
- **Minimal Footprint**: Single-threaded blocking state machine (no Tokio runtime), ~1–2 MB RSS, small stripped ELF binary. Optional `--no-default-features` HTTP-only build for ultra-tiny flash budgets.
- **Full AegisWOL v1 Protocol & Security Compliance**:
  - IETF `ChaCha20-Poly1305` (RFC 8439) AEAD with domain-separated AAD (`AEGISWOL1\x00<domain>\x00<client_id>`).
  - Bidirectional v1 test vectors are embedded in the test suite and verified byte-for-byte (C2S seal, S2C open), with no sibling checkout required.
  - Strict canonical RFC 4648 Base64, duplicate-key-rejecting JSON parser, strict `req_nonce` verification, zeroized `Psk` on drop, zero secret logging.
  - No wall-clock dependency **in the protocol state machine**: backoff, ACK TTL and `execute_within_ms` use `CLOCK_MONOTONIC` only, so polls work even when the router clock is `1970-01-01`. TLS certificate validation in `strict`/`auto` mode necessarily consults the system clock (see `tls_verify` below); `auto` and `no_time` are the clock-less options.
  - Hard 64 KiB streaming HTTP response cap, zero automatic HTTP retries, zero 3xx redirects, `1->2->4->8->16->30s` exponential backoff with ±25% CSPRNG jitter.
  - 32-entry FIFO deduplication ring buffer, RAM-resident unconfirmed `pending_acks` (kept across poll cycles, **not** across restarts), `execute_within_ms` monotonic window enforcement, and optional Linux `SO_BINDTODEVICE` (`--interface br-lan`) for multi-homed hosts/routers.
  - `--use-report` sends an extra `POST /api/v1/client/report` **after** a successful poll when that poll produced fresh ACKs/failures. `/poll` always runs on every cycle and is never replaced, so a single unacknowledged ACK cannot stall wake-task delivery.
- **Dual-Stack HTTP & HTTPS (including Clockless Routers)**:
  - Pure-Rust `rustls` + `rustls-rustcrypto` with bundled Mozilla roots (`webpki-roots`), `--ca-cert`, and HTTP/1.1 Keep-Alive connection reuse (zero TLS handshakes in steady-state polling).
  - Five selectable `tls_verify` policies: `strict` (default), `auto` (falls back to `no_time` when clock is stuck at 1970), `no_time` (verifies CA + hostname, ignores certificate dates), `pin` (verifies SPKI SHA-256 pin without CA or clock; discover pins via `aegiswol-client tls-pin <url>`), and `none` (encryption only). In all modes, AegisWOL's `ChaCha20-Poly1305` PSK AEAD still authenticates every payload.

---

## Building from Source

Requires Rust 1.87 or newer (`rust-version` in `Cargo.toml`); verified with rustc 1.100.

```bash
# Install targets once
rustup target add \
  armv7-unknown-linux-musleabi \
  armv7-unknown-linux-musleabihf \
  aarch64-unknown-linux-musl \
  x86_64-unknown-linux-musl

# Run formatting, clippy, and tests (with and without TLS)
make check

# Inspect the full OS x Arch matrix
make list-targets

# Build all 8 valid OS x Arch combinations into ./dist/
make build-all

# Build HTTP-only (no TLS) variants
make build-all-notls

# Build a specific OS, Arch, or combination
make build-miwifi                         # miwifi/arm32 + miwifi/arm64
make build OS=miwifi ARCH=arm32           # single pair
make build OS=openwrt,debian ARCH=arm64,x64
make build OS=debian ARCH=x64 TLS=both    # both TLS and no-TLS

# Or invoke scripts/build.sh directly for fine-grained control
bash scripts/build.sh --target miwifi/arm32 --target debian/x64
bash scripts/build.sh --os miwifi --dry-run
```

---

## License

MIT © 2026 Remik1r3n. See [LICENSE](LICENSE).
