#!/usr/bin/env bash
# Extensible OS x Arch cross-build and packaging orchestrator for AegisWOL Client Rust.
#
# Architecture modules live in: scripts/build.d/arch/<arch>.sh
# OS modules live in:           scripts/build.d/os/<os>.sh
#
# Adding a new OS or architecture requires only dropping a new module file into
# scripts/build.d/{os,arch}/ and listing the supported arch in the OS module(s).

set -euo pipefail

# Packaging runs in this shell (see below) and writes its artifact list here.
# Clean it up even when `set -e` aborts mid-build.
PKG_LIST_FILE=""
cleanup() {
	if [ -n "$PKG_LIST_FILE" ] && [ -f "$PKG_LIST_FILE" ]; then
		rm -f "$PKG_LIST_FILE"
	fi
}
trap cleanup EXIT

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
ARCH_DIR="${ROOT_DIR}/scripts/build.d/arch"
OS_DIR="${ROOT_DIR}/scripts/build.d/os"

export PATH="${HOME}/.cargo/bin:${PATH}"

OUT_DIR="${ROOT_DIR}/dist"
TLS_MODE="tls" # tls | notls | both
BINARY_ONLY=0
DRY_RUN=0
LIST_ONLY=0
RUST_TARGET_OVERRIDE=""
OS_FILTER=""
ARCH_FILTER=""
EXPLICIT_TARGETS=()

usage() {
	cat <<EOF
Usage: $0 [OPTIONS]

Build and package AegisWOL Client Rust for any valid (OS, Arch) combination.

OPTIONS:
  --os <list>             Comma-separated OS list or 'all' (e.g. openwrt,miwifi,debian; alias: xiaoqiang)
  --arch <list>           Comma-separated arch list or 'all' (e.g. arm32,arm64,x64)
  --target <os>/<arch>    Explicit OS/Arch pair (repeatable; e.g. --target miwifi/arm32)
  --rust-target <triple>  Override resolved Cargo target triple for selected builds
  --no-tls                Build HTTP-only variant (--no-default-features)
  --both-tls              Build both TLS and HTTP-only variants
  --binary-only           Compile raw binaries into <out-dir>/bin without OS bundles
  --out-dir <dir>         Output directory (default: ./dist)
  --list                  List all discovered OSes, architectures, and valid combinations
  --dry-run               Show planned Cargo builds and packages without executing them
  -h, --help              Show this help

EXAMPLES:
  $0                                      # Build all valid OS x Arch combinations (TLS)
  $0 --os miwifi                          # Build all MiWiFi targets (arm32, arm64)
  $0 --os miwifi --arch arm32             # Build MiWiFi ARM32 only
  $0 --os openwrt,debian --arch arm64,x64 # Build 4 combinations
  $0 --target miwifi/arm32 --target debian/x64 --both-tls
  $0 --list
EOF
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--os) OS_FILTER="$2"; shift 2 ;;
		--arch) ARCH_FILTER="$2"; shift 2 ;;
		--target) EXPLICIT_TARGETS+=("$2"); shift 2 ;;
		--rust-target) RUST_TARGET_OVERRIDE="$2"; shift 2 ;;
		--no-tls) TLS_MODE="notls"; shift ;;
		--both-tls) TLS_MODE="both"; shift ;;
		--binary-only) BINARY_ONLY=1; shift ;;
		--out-dir) OUT_DIR="$2"; shift 2 ;;
		--list) LIST_ONLY=1; shift ;;
		--dry-run) DRY_RUN=1; shift ;;
		-h|--help) usage; exit 0 ;;
		*) echo "error: unknown option '$1'" >&2; usage >&2; exit 2 ;;
	esac
done

# Deterministic gzipped tarball helper used by OS modules
make_tar_gz() {
	local chdir="$1"
	local entry="$2"
	local out_file="$3"
	local tar_args=(--owner=0 --group=0 --numeric-owner)
	if tar --help 2>/dev/null | grep -q -- '--sort'; then
		tar_args+=(--sort=name)
	fi
	if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
		tar_args+=(--mtime="@${SOURCE_DATE_EPOCH}")
	fi
	tar "${tar_args[@]}" -C "$chdir" -cf - "$entry" | gzip -n -9 > "$out_file"
}

normalize_os() {
	case "${1,,}" in
		xiaoqiang|miwifi) echo "miwifi" ;;
		*) echo "${1,,}" ;;
	esac
}

normalize_arch() {
	case "${1,,}" in
		arm|armv7|armhf) echo "arm32" ;;
		aarch64) echo "arm64" ;;
		x86_64|amd64) echo "x64" ;;
		*) echo "${1,,}" ;;
	esac
}

discover_modules() {
	local dir="$1"
	local f
	for f in "${dir}"/*.sh; do
		[ -f "$f" ] || continue
		basename "$f" .sh
	done | LC_ALL=C sort
}

mapfile -t ALL_OSES < <(discover_modules "$OS_DIR")
mapfile -t ALL_ARCHES < <(discover_modules "$ARCH_DIR")

load_arch() {
	local arch_id="$1"
	local file="${ARCH_DIR}/${arch_id}.sh"
	if [ ! -f "$file" ]; then
		echo "error: unknown arch '${arch_id}' (available: ${ALL_ARCHES[*]})" >&2
		exit 2
	fi
	ARCH_ID=""
	ARCH_DESC=""
	ARCH_DEFAULT_RUST_TARGET=""
	ARCH_SOFTFLOAT_RUST_TARGET=""
	ARCH_DEBIAN_NAME=""
	ARCH_CARGO_TOOLCHAIN=""
	ARCH_CARGO_EXTRA_FLAGS=()
	ARCH_RUSTFLAGS=""
	# shellcheck source=/dev/null
	source "$file"
}

load_os() {
	local os_id="$1"
	local file="${OS_DIR}/${os_id}.sh"
	if [ ! -f "$file" ]; then
		echo "error: unknown OS '${os_id}' (available: ${ALL_OSES[*]})" >&2
		exit 2
	fi
	OS_ID=""
	OS_DESC=""
	OS_SUPPORTED_ARCHES=()
	unset -f os_resolve_rust_target os_package 2>/dev/null || true
	# shellcheck source=/dev/null
	source "$file"
}

os_supports_arch() {
	local wanted="$1"
	local a
	for a in "${OS_SUPPORTED_ARCHES[@]}"; do
		if [ "$a" = "$wanted" ]; then
			return 0
		fi
	done
	return 1
}

resolve_pair_rust_target() {
	local os_id="$1"
	local arch_id="$2"
	load_arch "$arch_id"
	load_os "$os_id"
	if [ -n "$RUST_TARGET_OVERRIDE" ]; then
		echo "$RUST_TARGET_OVERRIDE"
	else
		os_resolve_rust_target "$arch_id"
	fi
}

if [ "$LIST_ONLY" -eq 1 ]; then
	echo "Discovered OSes:   ${ALL_OSES[*]}"
	echo "Discovered Arches: ${ALL_ARCHES[*]}"
	echo ""
	printf "%-10s %-8s %-34s %s\n" "OS" "ARCH" "RUST_TARGET" "DESCRIPTION"
	printf "%-10s %-8s %-34s %s\n" "----------" "--------" "----------------------------------" "----------------------------------------"
	for o in "${ALL_OSES[@]}"; do
		load_os "$o"
		for a in "${ALL_ARCHES[@]}"; do
			if os_supports_arch "$a"; then
				load_arch "$a"
				rt="$(resolve_pair_rust_target "$o" "$a")"
				printf "%-10s %-8s %-34s %s\n" "$o" "$a" "$rt" "${OS_DESC} / ${ARCH_DESC}"
			fi
		done
	done
	exit 0
fi

# Build list of selected (os, arch) pairs
SELECTED_PAIRS=()
declare -A SEEN_PAIRS=()

add_pair() {
	local os_id="$1"
	local arch_id="$2"
	local strict="$3" # 1 = fail on unsupported pair, 0 = skip silently

	load_os "$os_id"
	load_arch "$arch_id"

	if ! os_supports_arch "$arch_id"; then
		if [ "$strict" -eq 1 ]; then
			echo "error: unsupported OS/Arch combination '${os_id}/${arch_id}' (${os_id} supports: ${OS_SUPPORTED_ARCHES[*]})" >&2
			exit 2
		fi
		return 0
	fi

	local key="${os_id}/${arch_id}"
	if [ -z "${SEEN_PAIRS[$key]+x}" ]; then
		SEEN_PAIRS[$key]=1
		SELECTED_PAIRS+=("$key")
	fi
}

if [ "${#EXPLICIT_TARGETS[@]}" -gt 0 ]; then
	if [ -n "$OS_FILTER" ] || [ -n "$ARCH_FILTER" ]; then
		echo "error: --target cannot be combined with --os or --arch" >&2
		exit 2
	fi
	for spec in "${EXPLICIT_TARGETS[@]}"; do
		if [[ "$spec" != */* ]]; then
			echo "error: invalid --target '${spec}' (expected <os>/<arch>, e.g. miwifi/arm32)" >&2
			exit 2
		fi
		o="$(normalize_os "${spec%%/*}")"
		a="$(normalize_arch "${spec#*/}")"
		add_pair "$o" "$a" 1
	done
else
	WANTED_OSES=()
	WANTED_ARCHES=()
	STRICT_COMBO=0

	if [ -z "$OS_FILTER" ] || [ "${OS_FILTER,,}" = "all" ]; then
		WANTED_OSES=("${ALL_OSES[@]}")
	else
		IFS=',' read -r -a raw_oses <<< "$OS_FILTER"
		for o in "${raw_oses[@]}"; do
			[ -n "$o" ] && WANTED_OSES+=("$(normalize_os "$o")")
		done
	fi

	if [ -z "$ARCH_FILTER" ] || [ "${ARCH_FILTER,,}" = "all" ]; then
		WANTED_ARCHES=("${ALL_ARCHES[@]}")
	else
		IFS=',' read -r -a raw_arches <<< "$ARCH_FILTER"
		for a in "${raw_arches[@]}"; do
			[ -n "$a" ] && WANTED_ARCHES+=("$(normalize_arch "$a")")
		done
	fi

	# If both OS and Arch were explicitly narrowed (not 'all'), reject invalid combos loudly.
	if [ -n "$OS_FILTER" ] && [ "${OS_FILTER,,}" != "all" ] \
		&& [ -n "$ARCH_FILTER" ] && [ "${ARCH_FILTER,,}" != "all" ]; then
		STRICT_COMBO=1
	fi

	for o in "${WANTED_OSES[@]}"; do
		for a in "${WANTED_ARCHES[@]}"; do
			add_pair "$o" "$a" "$STRICT_COMBO"
		done
	done
fi

if [ "${#SELECTED_PAIRS[@]}" -eq 0 ]; then
	echo "error: no valid OS/Arch combinations matched your selection" >&2
	exit 2
fi

case "$TLS_MODE" in
	tls) TLS_VARIANTS=(tls) ;;
	notls) TLS_VARIANTS=(notls) ;;
	both) TLS_VARIANTS=(tls notls) ;;
esac

# Extract crate version from Cargo.toml (single source of truth)
VERSION="$(awk -F'"' '/^version *= *"/ {print $2; exit}' "${ROOT_DIR}/Cargo.toml")"
[ -n "$VERSION" ] || { echo "error: could not parse version from Cargo.toml" >&2; exit 1; }

# Compute deduplicated Cargo builds: key = "<arch_id>|<rust_target>|<variant>"
BUILD_KEYS=()
declare -A SEEN_BUILDS=()

for variant in "${TLS_VARIANTS[@]}"; do
	for pair in "${SELECTED_PAIRS[@]}"; do
		o="${pair%%/*}"
		a="${pair#*/}"
		rt="$(resolve_pair_rust_target "$o" "$a")"
		bkey="${a}|${rt}|${variant}"
		if [ -z "${SEEN_BUILDS[$bkey]+x}" ]; then
			SEEN_BUILDS[$bkey]=1
			BUILD_KEYS+=("$bkey")
		fi
	done
done

echo "==> AegisWOL Client Rust v${VERSION} build plan"
echo "    Output dir: ${OUT_DIR}"
echo "    Pairs (${#SELECTED_PAIRS[@]}): ${SELECTED_PAIRS[*]}"
echo "    Variants:   ${TLS_VARIANTS[*]}"
echo "    Unique Cargo compilations (${#BUILD_KEYS[@]}):"
for bkey in "${BUILD_KEYS[@]}"; do
	IFS='|' read -r a rt variant <<< "$bkey"
	echo "      - ${rt} [${variant}] (arch=${a})"
done

if [ "$DRY_RUN" -eq 1 ]; then
	exit 0
fi

cd "$ROOT_DIR"
mkdir -p "${OUT_DIR}/bin"

# Verify required rustup targets are installed when using standard prebuilt std
if command -v rustup >/dev/null 2>&1; then
	INSTALLED_TARGETS="$(rustup target list --installed)"
	for bkey in "${BUILD_KEYS[@]}"; do
		IFS='|' read -r a rt variant <<< "$bkey"
		load_arch "$a"
		if [ -z "$ARCH_CARGO_TOOLCHAIN" ] && [ "${#ARCH_CARGO_EXTRA_FLAGS[@]}" -eq 0 ]; then
			if ! grep -qx "$rt" <<< "$INSTALLED_TARGETS"; then
				echo "error: Rust target '${rt}' is not installed. Run: rustup target add ${rt}" >&2
				exit 1
			fi
		fi
	done
fi

declare -A BUILT_BINS=()
ARTIFACTS=()

for bkey in "${BUILD_KEYS[@]}"; do
	IFS='|' read -r a rt variant <<< "$bkey"
	load_arch "$a"

	cargo_cmd=(cargo)
	if [ -n "$ARCH_CARGO_TOOLCHAIN" ]; then
		cargo_cmd+=("$ARCH_CARGO_TOOLCHAIN")
	fi
	cargo_cmd+=(build --release --locked --target "$rt")
	if [ "${#ARCH_CARGO_EXTRA_FLAGS[@]}" -gt 0 ]; then
		cargo_cmd+=("${ARCH_CARGO_EXTRA_FLAGS[@]}")
	fi

	suffix=""
	if [ "$variant" = "notls" ]; then
		cargo_cmd+=(--no-default-features)
		suffix="-notls"
	fi

	echo "==> Compiling ${rt} (${variant})..."
	# Cargo's RUSTFLAGS env var REPLACES (does not merge with) the rustflags in
	# .cargo/config.toml, so always re-apply the static-musl flags explicitly.
	# The arch modules currently leave ARCH_RUSTFLAGS empty; gating this on that
	# variable made the branch dead code and silently produced dynamically
	# linked binaries whenever a caller exported RUSTFLAGS.
	STATIC_FLAGS="-C target-feature=+crt-static -C link-self-contained=yes"
	RUSTFLAGS="${RUSTFLAGS:+${RUSTFLAGS} }${STATIC_FLAGS}${ARCH_RUSTFLAGS:+ ${ARCH_RUSTFLAGS}}" \
		"${cargo_cmd[@]}"

	src="target/${rt}/release/aegiswol-client"
	dst="${OUT_DIR}/bin/aegiswol-client-${rt}${suffix}"
	install -m 0755 "$src" "$dst"
	BUILT_BINS["${rt}|${variant}"]="$dst"
	ARTIFACTS+=("$dst")
	ls -lh "$dst"
done

if [ "$BINARY_ONLY" -eq 0 ]; then
	echo "==> Packaging OS bundles..."
	for variant in "${TLS_VARIANTS[@]}"; do
		suffix=""
		[ "$variant" = "notls" ] && suffix="-notls"
		for pair in "${SELECTED_PAIRS[@]}"; do
			o="${pair%%/*}"
			a="${pair#*/}"
			rt="$(resolve_pair_rust_target "$o" "$a")"
			bin_path="${BUILT_BINS["${rt}|${variant}"]}"
			load_arch "$a"
			load_os "$o"
			echo "==> Packaging ${o}/${a} (${variant})..."
			# Run os_package in THIS shell. A process substitution runs it in a
			# child whose exit status is swallowed by `set -e`, so a failed tar/ar
			# or a full disk used to still print "Done" with a partial manifest.
			PKG_LIST_FILE="$(mktemp)"
			os_package "$a" "$rt" "$bin_path" "$VERSION" "$suffix" "$OUT_DIR" > "$PKG_LIST_FILE"
			while IFS= read -r artifact; do
				[ -n "$artifact" ] || continue
				if [ ! -f "$artifact" ]; then
					echo "error: os_package reported a missing artifact: ${artifact}" >&2
					exit 1
				fi
				ARTIFACTS+=("$artifact")
				ls -lh "$artifact"
			done < "$PKG_LIST_FILE"
			rm -f "$PKG_LIST_FILE"
			PKG_LIST_FILE=""
		done
	done
fi

# Generate SHA256SUMS.txt over THIS build's artifacts only (relative paths).
# Scanning the whole OUT_DIR would silently include stale bundles from previous
# builds, other TLS variants, and unrelated hand-placed files.
(
	cd "$OUT_DIR"
	out_prefix="${OUT_DIR%/}"
	for f in "${ARTIFACTS[@]}"; do
		case "$f" in
			"$out_prefix"/*)
				f="${f#"$out_prefix"}"
				f="${f#/}"
				;;
		esac
		[ -f "$f" ] || continue
		sha256sum "$f"
	done | LC_ALL=C sort > SHA256SUMS.txt
)

echo "==> Done. Artifacts in ${OUT_DIR}:"
cat "${OUT_DIR}/SHA256SUMS.txt"
