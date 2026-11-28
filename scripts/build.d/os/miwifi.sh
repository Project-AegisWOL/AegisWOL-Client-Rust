# OS module: Xiaomi MiWiFi (XiaoQiang)
#
# All MiWiFi-specific build & packaging quirks are intentionally isolated
# in this module and under packaging/miwifi/:
# - No x64 target exists for Xiaomi MiWiFi routers (arm32 & arm64 only;
#   future architectures such as mipsel can be added here once an arch module exists).
# - ARM32 models use soft-float static musl (`armv7-unknown-linux-musleabi`) for
#   compatibility with constrained MiWiFi Linux kernels.
# - Bundle ships self-contained /data/aegiswol manager (aegiswol.sh), RAM tmpfs
#   logging, UCI firewall boot hook, and `tls_verify = auto` for 1970-clock boots.

OS_ID="miwifi"
OS_DESC="Xiaomi MiWiFi XiaoQiang (/data/aegiswol)"
OS_SUPPORTED_ARCHES=(arm32 arm64)

os_resolve_rust_target() {
	local arch_id="$1"
	if [ "$arch_id" = "arm32" ] && [ -n "${ARCH_SOFTFLOAT_RUST_TARGET:-}" ]; then
		echo "$ARCH_SOFTFLOAT_RUST_TARGET"
	else
		echo "$ARCH_DEFAULT_RUST_TARGET"
	fi
}

os_package() {
	local arch_id="$1"
	local _rust_target="$2"
	local bin_path="$3"
	local version="$4"
	local tls_suffix="$5"
	local out_dir="$6"

	local pkg_base="aegiswol-client-${version}-miwifi-${arch_id}${tls_suffix}"
	local stage_root
	stage_root="$(mktemp -d)"
	local stage="${stage_root}/${pkg_base}"

	mkdir -p "$stage"
	install -m 0755 "$bin_path" "${stage}/aegiswol-client"
	install -m 0755 "${ROOT_DIR}/packaging/miwifi/aegiswol.sh" "${stage}/aegiswol.sh"
	install -m 0644 "${ROOT_DIR}/packaging/miwifi/client.conf.example" "${stage}/client.conf.example"
	install -m 0755 "${ROOT_DIR}/packaging/miwifi/install.sh" "${stage}/install.sh"
	install -m 0644 "${ROOT_DIR}/packaging/miwifi/README.md" "${stage}/README.md"

	local out_tar="${out_dir}/${pkg_base}.tar.gz"
	make_tar_gz "$stage_root" "$pkg_base" "$out_tar"
	rm -rf "$stage_root"
	echo "$out_tar"
}
