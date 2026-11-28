#!/bin/sh
# Thin OS dispatcher for AegisWOL Client Rust installers.
# Each OS owns its own standalone installer under packaging/<os>/install.sh.
#
# Usage:
#   sh packaging/install.sh [--os openwrt|miwifi|debian] --binary <path> [--config <path>] [--enable]
#   sh packaging/install.sh [--os openwrt|miwifi|debian] --uninstall

set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
TARGET_OS=""

# Pull `--os <name>` out of ANY position, not just the first argument. Rotating
# the positional parameters keeps the remaining flags in their original order
# and preserves quoting for paths containing spaces.
remaining=$#
while [ "$remaining" -gt 0 ]; do
	arg="$1"
	shift
	remaining=$((remaining - 1))
	if [ "$arg" = "--os" ]; then
		[ "$remaining" -gt 0 ] || { echo "error: --os requires a value (openwrt|miwifi|debian)" >&2; exit 2; }
		TARGET_OS="$1"
		shift
		remaining=$((remaining - 1))
	else
		set -- "$@" "$arg"
	fi
done

# These run inside $(...), so they must REPORT "unknown" rather than exit:
# an exit in a command substitution only ends the subshell and leaves an
# empty PLATFORM behind.
normalize_os() {
	case "$1" in
		xiaoqiang|miwifi) echo "miwifi" ;;
		openwrt|debian) echo "$1" ;;
		*) echo "unknown" ;;
	esac
}

detect_os() {
	if [ -f /etc/xiaoqiang_version ]; then
		echo "miwifi"
	elif [ -f /etc/openwrt_release ]; then
		echo "openwrt"
	elif [ -f /etc/debian_version ]; then
		# systemd alone is NOT a Debian fingerprint: Fedora, Arch, etc. have it
		# too, and installing a Debian unit there would be wrong.
		echo "debian"
	else
		echo "unknown"
	fi
}

if [ -n "$TARGET_OS" ]; then
	PLATFORM="$(normalize_os "$TARGET_OS")"
else
	PLATFORM="$(detect_os)"
fi
if [ "$PLATFORM" = "unknown" ]; then
	echo "error: could not determine target OS ('${TARGET_OS:-auto-detect}'); pass --os <openwrt|miwifi|debian>" >&2
	exit 2
fi

INSTALLER="${SCRIPT_DIR}/${PLATFORM}/install.sh"
if [ ! -f "$INSTALLER" ]; then
	echo "error: installer not found for platform '${PLATFORM}': ${INSTALLER}" >&2
	exit 1
fi

echo "Using ${PLATFORM} installer (${INSTALLER})"
exec sh "$INSTALLER" "$@"
