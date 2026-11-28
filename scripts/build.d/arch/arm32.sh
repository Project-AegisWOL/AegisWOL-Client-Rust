# Architecture module: arm32 (32-bit ARMv7)
#
# Defaults to hard-float VFPv3+ (`armv7-unknown-linux-musleabihf`) for Debian `armhf`.
# Router OS modules (OpenWrt, MiWiFi) may select `ARCH_SOFTFLOAT_RUST_TARGET`
# (`armv7-unknown-linux-musleabi`) for universal ARMv7 compatibility regardless of VFP.

ARCH_ID="arm32"
ARCH_DESC="32-bit ARMv7 (EABI)"
ARCH_DEFAULT_RUST_TARGET="armv7-unknown-linux-musleabihf"
ARCH_SOFTFLOAT_RUST_TARGET="armv7-unknown-linux-musleabi"
ARCH_DEBIAN_NAME="armhf"
