#!/bin/sh
# MiWiFi self-contained service manager for AegisWOL Client Rust
#
# Xiaomi MiWiFi quirks:
# - Read-only SquashFS `/` -> all persistent files live under /data/aegiswol
# - All runtime logs/PIDs live in RAM tmpfs (/tmp) to avoid UBIFS flash wear
# - Bounded log size (auto-trimmed at 128 KiB) so /tmp never fills up
# - BusyBox ash-compatible watchdog (no procd / setsid assumptions)
# - Reversible boot persistence via UCI firewall include hook
#
# Usage:
#   /data/aegiswol/aegiswol.sh {start|stop|restart|status|logs|check|enable|disable|uninstall}

BASE_DIR="/data/aegiswol"
BIN="${BASE_DIR}/aegiswol-client"
CONF="${BASE_DIR}/client.conf"
ENABLE_FLAG="${BASE_DIR}/enabled"
PID_FILE="/tmp/aegiswol.pid"
WATCHDOG_PID_FILE="/tmp/aegiswol-watchdog.pid"
LOG_FILE="/tmp/aegiswol.log"
MAX_LOG_BYTES=131072

is_running() {
	if [ -f "$PID_FILE" ]; then
		pid="$(cat "$PID_FILE" 2>/dev/null)"
		if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
			# kill -0 alone is fooled by PID reuse on long-running routers.
			# /proc may be absent on unusual systems: in that case fall back to
			# the old behaviour rather than reporting "stopped" incorrectly.
			if [ ! -r "/proc/${pid}/cmdline" ] || grep -q 'aegiswol-client' "/proc/${pid}/cmdline" 2>/dev/null; then
				return 0
			fi
		fi
	fi
	return 1
}

trim_log() {
	[ -f "$LOG_FILE" ] || return 0
	sz="$(wc -c < "$LOG_FILE" 2>/dev/null || echo 0)"
	if [ "$sz" -gt "$MAX_LOG_BYTES" ] 2>/dev/null; then
		# Write back IN PLACE. Replacing the inode with `mv` leaves the running
		# client holding an fd to an unlinked file: subsequent log lines vanish
		# and the tmpfs space is not reclaimed until the process exits.
		tail -c 32768 "$LOG_FILE" > "${LOG_FILE}.tmp" 2>/dev/null || {
			rm -f "${LOG_FILE}.tmp"
			return 0
		}
		cat "${LOG_FILE}.tmp" > "$LOG_FILE" 2>/dev/null || true
		rm -f "${LOG_FILE}.tmp"
	fi
}

# Run independently of the client's lifetime. run_watchdog blocks in `wait`
# while the daemon is healthy, so a trim_log call inside that loop would never
# fire again and /tmp (RAM) would grow without bound.
trim_log_loop() {
	while [ -f "$WATCHDOG_PID_FILE" ]; do
		trim_log
		sleep 30
	done
}

check_cfg() {
	[ -x "$BIN" ] || { echo "error: binary not found or not executable: $BIN"; return 1; }
	[ -f "$CONF" ] || { echo "error: config not found: $CONF"; return 1; }
	"$BIN" check-config --config "$CONF"
}

run_watchdog() {
	trim_log
	trim_log_loop &
	trimmer_pid=$!
	while [ -f "$WATCHDOG_PID_FILE" ]; do
		"$BIN" run --config "$CONF" >> "$LOG_FILE" 2>&1 &
		child_pid=$!
		echo "$child_pid" > "$PID_FILE"
		wait "$child_pid"
		rc=$?
		rm -f "$PID_FILE"
		# Exit cleanly if stop removed watchdog marker
		[ -f "$WATCHDOG_PID_FILE" ] || break
		echo "aegiswol-watchdog: client exited (rc=$rc), restarting in 3s" >> "$LOG_FILE"
		sleep 3
	done
	kill "$trimmer_pid" 2>/dev/null || true
}

start_daemon() {
	if is_running; then
		echo "aegiswol-client is already running (pid $(cat "$PID_FILE"))"
		return 0
	fi
	check_cfg || return 1

	# Clean stale watchdog if any
	if [ -f "$WATCHDOG_PID_FILE" ]; then
		wpid="$(cat "$WATCHDOG_PID_FILE" 2>/dev/null)"
		if [ -n "$wpid" ] && kill -0 "$wpid" 2>/dev/null; then
			kill "$wpid" 2>/dev/null || true
		fi
		rm -f "$WATCHDOG_PID_FILE"
	fi

	# Launch detached watchdog subshell (BusyBox ash compatible, no setsid required)
	touch "$WATCHDOG_PID_FILE"
	(
		trap '' HUP
		run_watchdog
	) </dev/null >/dev/null 2>&1 &
	local watchdog_pid
	watchdog_pid=$!
	# If stop_daemon removed the marker while we were forking, writing our PID now
	# would resurrect a marker for a watchdog that is no longer wanted and make the
	# stop ineffective. Do not recreate it in that case.
	if [ ! -f "$WATCHDOG_PID_FILE" ]; then
		kill "$watchdog_pid" 2>/dev/null || true
		child="$(cat "$PID_FILE" 2>/dev/null)"
		if [ -n "$child" ]; then kill "$child" 2>/dev/null || true; fi
		rm -f "$PID_FILE"
		echo "error: start was interrupted by stop" >&2
		return 1
	fi
	echo "$watchdog_pid" > "$WATCHDOG_PID_FILE"

	# Wait briefly for child PID
	i=0
	while [ "$i" -lt 10 ]; do
		if is_running; then
			echo "aegiswol-client started (pid $(cat "$PID_FILE"))"
			return 0
		fi
		sleep 1
		i=$((i + 1))
	done
	echo "error: aegiswol-client failed to start; check $LOG_FILE"
	return 1
}

stop_daemon() {
	if [ -f "$WATCHDOG_PID_FILE" ]; then
		wpid="$(cat "$WATCHDOG_PID_FILE" 2>/dev/null)"
		rm -f "$WATCHDOG_PID_FILE"
		if [ -n "$wpid" ] && kill -0 "$wpid" 2>/dev/null; then
			kill "$wpid" 2>/dev/null || true
		fi
	fi
	if [ -f "$PID_FILE" ]; then
		pid="$(cat "$PID_FILE" 2>/dev/null)"
		if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
			kill -TERM "$pid" 2>/dev/null || true
			i=0
			while [ "$i" -lt 5 ] && kill -0 "$pid" 2>/dev/null; do
				sleep 1
				i=$((i + 1))
			done
			kill -0 "$pid" 2>/dev/null && kill -KILL "$pid" 2>/dev/null || true
		fi
		rm -f "$PID_FILE"
	fi
	echo "aegiswol-client stopped"
}

status_daemon() {
	if is_running; then
		pid="$(cat "$PID_FILE")"
		rss="$(awk '/VmRSS:/ {print $2 " " $3}' "/proc/${pid}/status" 2>/dev/null || echo unknown)"
		echo "running (pid=${pid}, rss=${rss})"
		return 0
	else
		echo "stopped"
		return 3
	fi
}

enable_autostart() {
	touch "$ENABLE_FLAG"
	if command -v uci >/dev/null 2>&1; then
		uci set firewall.aegiswol=include
		uci set firewall.aegiswol.type='script'
		uci set firewall.aegiswol.path="${BASE_DIR}/aegiswol.sh"
		uci set firewall.aegiswol.reload='1'
		uci commit firewall
		echo "autostart enabled via UCI firewall.aegiswol include hook"
	else
		echo "warning: uci not found; created $ENABLE_FLAG only"
	fi
}

disable_autostart() {
	rm -f "$ENABLE_FLAG"
	if command -v uci >/dev/null 2>&1; then
		uci -q delete firewall.aegiswol || true
		uci commit firewall
		echo "autostart disabled (removed UCI firewall.aegiswol hook)"
	fi
}

uninstall_all() {
	stop_daemon
	disable_autostart
	rm -f "$LOG_FILE" "${LOG_FILE}.tmp" "$PID_FILE" "$WATCHDOG_PID_FILE"
	echo "Stopped and removed autostart hooks."
	echo "To remove binaries and config completely, run: rm -rf ${BASE_DIR}"
}

# When invoked with no arguments by UCI firewall reload hook, start idempotently if enabled.
CMD="${1:-boot}"
case "$CMD" in
	boot)
		[ -f "$ENABLE_FLAG" ] || exit 0
		is_running || start_daemon >/dev/null 2>&1
		;;
	start)
		start_daemon
		;;
	stop)
		stop_daemon
		;;
	restart)
		stop_daemon
		start_daemon
		;;
	status)
		status_daemon
		;;
	logs)
		[ -f "$LOG_FILE" ] && tail -n 100 "$LOG_FILE" || echo "(no log file yet)"
		;;
	check)
		check_cfg
		;;
	enable)
		enable_autostart
		;;
	disable)
		disable_autostart
		;;
	uninstall)
		uninstall_all
		;;
	*)
		echo "Usage: $0 {start|stop|restart|status|logs|check|enable|disable|uninstall}"
		exit 2
		;;
esac
