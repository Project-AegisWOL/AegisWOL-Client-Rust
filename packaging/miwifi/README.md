# AegisWOL Client on Xiaomi MiWiFi (XiaoQiang)

Xiaomi MiWiFi is a heavily customized OpenWrt derivative with several OS-level quirks.
All MiWiFi-specific workarounds are isolated in this directory and `scripts/build.d/os/miwifi.sh`.

## MiWiFi Quirks Handled Here

1. **Read-only SquashFS `/`**: Standard `/usr/bin` and `/etc/init.d` are read-only or reset on upgrade. All persistent files live under writable `/data/aegiswol/`.
2. **UBIFS flash wear & tiny `/tmp`**: Runtime PIDs and logs stay in RAM `/tmp` and logs auto-trim at 128 KiB.
3. **No reliable `procd` persistence**: Boot persistence uses a reversible UCI `firewall.aegiswol` include script hook (`aegiswol.sh enable` / `disable`).
4. **BusyBox `ash` watchdog**: `aegiswol.sh` manages a minimal detached subshell watchdog without requiring `setsid` or `procd`.
5. **1970-01-01 boot clock**: Many models lack an RTC battery. The template config defaults to `tls_verify = auto` so HTTPS works immediately before NTP syncs and tightens to `strict` once the clock is valid.
6. **ARM32 soft-float ABI**: `miwifi/arm32` compiles with `armv7-unknown-linux-musleabi` (static soft-float) to run across all ARMv7 models regardless of VFP configuration. `miwifi/arm64` uses `aarch64-unknown-linux-musl`.

## Quick Install

Extract the `aegiswol-client-<version>-miwifi-<arch>.tar.gz` bundle on the router (e.g. under `/tmp/aegiswol-pkg`) and run:

```sh
sh install.sh
vi /data/aegiswol/client.conf
/data/aegiswol/aegiswol.sh check
/data/aegiswol/aegiswol.sh start
/data/aegiswol/aegiswol.sh enable
```

## Management

```sh
/data/aegiswol/aegiswol.sh status
/data/aegiswol/aegiswol.sh logs
/data/aegiswol/aegiswol.sh restart
/data/aegiswol/aegiswol.sh disable
/data/aegiswol/aegiswol.sh uninstall
```
