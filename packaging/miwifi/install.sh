#!/bin/sh
# Standalone installer for Xiaomi MiWiFi XiaoQiang.
#
# Isolates XiaoQiang storage & service quirks:
# - Installs persistent binary, manager script, and config under /data/aegiswol
# - Never writes to read-only SquashFS `/`
#
# Usage:
#   sh install.sh [--binary ./aegiswol-client] [--config ./client.conf] [--enable] [--force]
#   sh install.sh --uninstall

set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
BASE_DIR="/data/aegiswol"
BINARY=""
CONFIG_SRC=""
DO_ENABLE=0
DO_UNINSTALL=0
DO_PURGE=0
FORCE=0

while [ "$#" -gt 0 ]; do
	case "$1" in
		--binary) BINARY="$2"; shift 2 ;;
		--config) CONFIG_SRC="$2"; shift 2 ;;
		--enable) DO_ENABLE=1; shift ;;
		--uninstall) DO_UNINSTALL=1; shift ;;
		--purge) DO_PURGE=1; shift ;;
		--force) FORCE=1; shift ;;
		-h|--help)
			echo "Usage: $0 [--binary <path>] [--config <path>] [--enable] [--force]"
			echo "       $0 --uninstall [--purge]"
			exit 0
			;;
		*) echo "Unknown option: $1" >&2; exit 2 ;;
	esac
done

if [ "$DO_UNINSTALL" -eq 1 ]; then
	[ -x "${BASE_DIR}/aegiswol.sh" ] && "${BASE_DIR}/aegiswol.sh" uninstall || true
	# The call above is deliberately tolerant: if the manager script is missing
	# or failed, its `disable_autostart` never ran and the UCI hook would still
	# point at the file we are about to delete. Remove it unconditionally.
	if command -v uci >/dev/null 2>&1; then
		uci -q delete firewall.aegiswol || true
		uci commit firewall || true
	fi
	# client.conf contains the PSK. `aegiswol.sh uninstall` tells the user that
	# removing it is a separate, explicit action -- so do not silently do it here.
	rm -f "${BASE_DIR}/aegiswol-client" "${BASE_DIR}/aegiswol.sh" \
		"${BASE_DIR}/README.md" "${BASE_DIR}/client.conf.example" \
		"${BASE_DIR}/install.sh" "${BASE_DIR}/enabled"
	if [ "$DO_PURGE" -eq 1 ]; then
		rm -rf "$BASE_DIR"
		echo "Uninstalled AegisWOL and purged ${BASE_DIR} (including client.conf)"
	else
		echo "Uninstalled AegisWOL from ${BASE_DIR}; configuration kept at ${BASE_DIR}/client.conf"
		echo "To remove the configuration too: $0 --uninstall --purge (or rm -rf ${BASE_DIR})"
	fi
	exit 0
fi

if [ "$FORCE" -ne 1 ] && [ ! -d /data ]; then
	echo "error: /data directory not found; this installer is for Xiaomi MiWiFi XiaoQiang (use --force to override)" >&2
	exit 1
fi

if [ -z "$BINARY" ] && [ -f "${SCRIPT_DIR}/aegiswol-client" ]; then
	BINARY="${SCRIPT_DIR}/aegiswol-client"
fi
[ -n "$BINARY" ] && [ -f "$BINARY" ] || { echo "error: --binary <path> is required" >&2; exit 2; }

mkdir -p "$BASE_DIR"
chmod 0700 "$BASE_DIR"
cp "$BINARY" "${BASE_DIR}/aegiswol-client"
chmod 0755 "${BASE_DIR}/aegiswol-client"
cp "${SCRIPT_DIR}/aegiswol.sh" "${BASE_DIR}/aegiswol.sh"
chmod 0755 "${BASE_DIR}/aegiswol.sh"

if [ -n "$CONFIG_SRC" ]; then
	[ -f "$CONFIG_SRC" ] || { echo "error: --config file not found: $CONFIG_SRC" >&2; exit 2; }
	cp "$CONFIG_SRC" "${BASE_DIR}/client.conf"
	chmod 0600 "${BASE_DIR}/client.conf"
elif [ ! -f "${BASE_DIR}/client.conf" ] && [ -f "${SCRIPT_DIR}/client.conf.example" ]; then
	cp "${SCRIPT_DIR}/client.conf.example" "${BASE_DIR}/client.conf"
	chmod 0600 "${BASE_DIR}/client.conf"
	echo "Installed template config at ${BASE_DIR}/client.conf (edit server_url, client_id, and PSK before starting)"
fi

if [ "$DO_ENABLE" -eq 1 ]; then
	"${BASE_DIR}/aegiswol.sh" enable
	"${BASE_DIR}/aegiswol.sh" restart
else
	echo "Installed to ${BASE_DIR}. Next steps:"
	echo "  1. Edit ${BASE_DIR}/client.conf (chmod 0600)"
	echo "  2. ${BASE_DIR}/aegiswol.sh check"
	echo "  3. ${BASE_DIR}/aegiswol.sh start"
	echo "  4. ${BASE_DIR}/aegiswol.sh enable   # persist across reboots via UCI firewall hook"
fi
