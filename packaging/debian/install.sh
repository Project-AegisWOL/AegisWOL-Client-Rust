#!/bin/sh
# Standalone installer for Debian / Ubuntu (systemd).
#
# Usage:
#   sudo sh install.sh [--binary ./aegiswol-client] [--config ./client.conf] [--enable]
#   sudo sh install.sh --uninstall

set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
BINARY=""
CONFIG_SRC=""
DO_ENABLE=0
DO_UNINSTALL=0

while [ "$#" -gt 0 ]; do
	case "$1" in
		--binary) BINARY="$2"; shift 2 ;;
		--config) CONFIG_SRC="$2"; shift 2 ;;
		--enable) DO_ENABLE=1; shift ;;
		--uninstall) DO_UNINSTALL=1; shift ;;
		-h|--help)
			echo "Usage: $0 [--binary <path>] [--config <path>] [--enable]"
			echo "       $0 --uninstall"
			exit 0
			;;
		*) echo "Unknown option: $1" >&2; exit 2 ;;
	esac
done

if [ "$(id -u)" -ne 0 ]; then
	echo "error: Debian installation requires root privileges (try sudo)" >&2
	exit 1
fi

if [ "$DO_UNINSTALL" -eq 1 ]; then
	if command -v systemctl >/dev/null 2>&1; then
		systemctl stop aegiswol-client.service >/dev/null 2>&1 || true
		systemctl disable aegiswol-client.service >/dev/null 2>&1 || true
	fi
	rm -f /etc/systemd/system/aegiswol-client.service /usr/bin/aegiswol-client
	if command -v systemctl >/dev/null 2>&1; then
		systemctl daemon-reload >/dev/null 2>&1 || true
	fi
	echo "Uninstalled AegisWOL binary and systemd unit (config kept in /etc/aegiswol)"
	exit 0
fi

if [ -z "$BINARY" ] && [ -f "${SCRIPT_DIR}/aegiswol-client" ]; then
	BINARY="${SCRIPT_DIR}/aegiswol-client"
fi
[ -n "$BINARY" ] && [ -f "$BINARY" ] || { echo "error: --binary <path> is required" >&2; exit 2; }

if ! getent group aegiswol >/dev/null 2>&1; then
	groupadd --system aegiswol
fi
if ! getent passwd aegiswol >/dev/null 2>&1; then
	useradd --system --gid aegiswol --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin aegiswol
fi

install -d -m 0750 -o root -g aegiswol /etc/aegiswol
install -m 0755 "$BINARY" /usr/bin/aegiswol-client
install -m 0644 "${SCRIPT_DIR}/aegiswol-client.service" /etc/systemd/system/aegiswol-client.service

if [ -n "$CONFIG_SRC" ]; then
	[ -f "$CONFIG_SRC" ] || { echo "error: --config file not found: $CONFIG_SRC" >&2; exit 2; }
	install -m 0600 -o aegiswol -g aegiswol "$CONFIG_SRC" /etc/aegiswol/client.conf
elif [ ! -f /etc/aegiswol/client.conf ]; then
	if [ -f "${SCRIPT_DIR}/client.conf.example" ]; then
		install -m 0600 -o aegiswol -g aegiswol "${SCRIPT_DIR}/client.conf.example" /etc/aegiswol/client.conf
	elif [ -f "${SCRIPT_DIR}/../../config.example.conf" ]; then
		install -m 0600 -o aegiswol -g aegiswol "${SCRIPT_DIR}/../../config.example.conf" /etc/aegiswol/client.conf
	fi
	echo "Installed template config at /etc/aegiswol/client.conf (edit server_url, client_id, and PSK before starting)"
fi

if command -v systemctl >/dev/null 2>&1; then
	systemctl daemon-reload
fi

if [ "$DO_ENABLE" -eq 1 ]; then
	# The template config ships with a placeholder PSK. Enabling without a valid
	# config makes ExecStartPre fail later with a far less obvious systemd error.
	if ! /usr/bin/aegiswol-client check-config --config /etc/aegiswol/client.conf; then
		echo "error: /etc/aegiswol/client.conf is not valid; refusing to enable the service" >&2
		exit 1
	fi
	systemctl enable --now aegiswol-client.service
else
	echo "Installed to Debian. Next steps:"
	echo "  1. Edit /etc/aegiswol/client.conf (owner aegiswol:aegiswol, mode 0600)"
	echo "  2. sudo -u aegiswol /usr/bin/aegiswol-client check-config --config /etc/aegiswol/client.conf"
	echo "  3. sudo systemctl enable --now aegiswol-client.service"
	echo "  4. sudo journalctl -u aegiswol-client.service -f"
fi
