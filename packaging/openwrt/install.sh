#!/bin/sh
# Standalone installer for OpenWrt (procd + UCI).
#
# Usage:
#   sh install.sh [--binary ./aegiswol-client] [--config ./client.conf] [--enable]
#   sh install.sh --uninstall [--purge]

set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
BINARY=""
CONFIG_SRC=""
DO_ENABLE=0
DO_UNINSTALL=0
DO_PURGE=0

while [ "$#" -gt 0 ]; do
	case "$1" in
		--binary) BINARY="$2"; shift 2 ;;
		--config) CONFIG_SRC="$2"; shift 2 ;;
		--enable) DO_ENABLE=1; shift ;;
		--uninstall) DO_UNINSTALL=1; shift ;;
		--purge) DO_PURGE=1; shift ;;
			-h|--help)
				echo "Usage: $0 [--binary <path>] [--config <path>] [--enable]"
				echo "       $0 --uninstall [--purge]"
				exit 0
				;;
		*) echo "Unknown option: $1" >&2; exit 2 ;;
	esac
done

if [ "$DO_UNINSTALL" -eq 1 ]; then
	[ -x /etc/init.d/aegiswol ] && /etc/init.d/aegiswol stop || true
	[ -x /etc/init.d/aegiswol ] && /etc/init.d/aegiswol disable || true
	rm -f /etc/init.d/aegiswol /usr/bin/aegiswol-client
	# /etc/aegiswol holds the PSK and /etc/config/aegiswol the UCI settings.
	# Keep both on a plain uninstall (matching the Debian/MiWiFi installers);
	# only --purge removes them.
	if [ "$DO_PURGE" -eq 1 ]; then
		rm -f /etc/config/aegiswol
		rm -rf /etc/aegiswol
		echo "Uninstalled AegisWOL from OpenWrt (configuration purged)"
	else
		echo "Uninstalled AegisWOL from OpenWrt; configuration kept in /etc/config/aegiswol and /etc/aegiswol"
		echo "To remove it too: $0 --uninstall --purge"
	fi
	exit 0
fi

if [ -z "$BINARY" ] && [ -f "${SCRIPT_DIR}/aegiswol-client" ]; then
	BINARY="${SCRIPT_DIR}/aegiswol-client"
fi
[ -n "$BINARY" ] && [ -f "$BINARY" ] || { echo "error: --binary <path> is required" >&2; exit 2; }

mkdir -p /etc/aegiswol
chmod 0700 /etc/aegiswol
cp "$BINARY" /usr/bin/aegiswol-client
chmod 0755 /usr/bin/aegiswol-client
cp "${SCRIPT_DIR}/aegiswol.init" /etc/init.d/aegiswol
chmod 0755 /etc/init.d/aegiswol

if [ ! -f /etc/config/aegiswol ]; then
	cp "${SCRIPT_DIR}/aegiswol.config" /etc/config/aegiswol
	chmod 0644 /etc/config/aegiswol
fi

if [ -n "$CONFIG_SRC" ]; then
	[ -f "$CONFIG_SRC" ] || { echo "error: --config file not found: $CONFIG_SRC" >&2; exit 2; }
	cp "$CONFIG_SRC" /etc/aegiswol/client.conf
	chmod 0600 /etc/aegiswol/client.conf
	if command -v uci >/dev/null 2>&1; then
		uci set aegiswol.main.config_file='/etc/aegiswol/client.conf'
		uci set aegiswol.main.enabled='1'
		uci commit aegiswol
	fi
fi

if [ "$DO_ENABLE" -eq 1 ]; then
	/etc/init.d/aegiswol enable
	/etc/init.d/aegiswol restart
else
	echo "Installed to OpenWrt. Configure /etc/config/aegiswol and /etc/aegiswol/psk (0600), then:"
	echo "  /etc/init.d/aegiswol enable && /etc/init.d/aegiswol start"
fi
