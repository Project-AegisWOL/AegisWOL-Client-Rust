# OS module: Standard OpenWrt (procd + UCI)

OS_ID="openwrt"
OS_DESC="Standard OpenWrt (procd + UCI)"
OS_SUPPORTED_ARCHES=(arm32 arm64 x64)

# OpenWrt ARMv7 routers vary in VFP availability; static soft-float musleabi
# runs universally across both soft-float and hard-float ARMv7 OpenWrt builds.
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

	local pkg_base="aegiswol-client-${version}-openwrt-${arch_id}${tls_suffix}"
	local stage_root
	stage_root="$(mktemp -d)"
	local stage="${stage_root}/${pkg_base}"

	local sdk="${stage}/openwrt-sdk"
	mkdir -p "${sdk}/files"
	install -m 0755 "$bin_path" "${stage}/aegiswol-client"
	install -m 0755 "${ROOT_DIR}/packaging/openwrt/aegiswol.init" "${stage}/aegiswol.init"
	install -m 0644 "${ROOT_DIR}/packaging/openwrt/aegiswol.config" "${stage}/aegiswol.config"
	install -m 0755 "${ROOT_DIR}/packaging/openwrt/install.sh" "${stage}/install.sh"
	install -m 0644 "${ROOT_DIR}/config.example.conf" "${stage}/client.conf.example"
	sed "s/^PKG_VERSION:=.*/PKG_VERSION:=${version}/" \
		"${ROOT_DIR}/packaging/openwrt/Makefile" > "${sdk}/Makefile"
	# The SDK Makefile references ./aegiswol.init, ./aegiswol.config and
	# ./files/aegiswol-client relative to its OWN directory. Ship a ready-to-use
	# SDK tree instead of leaving those files one level up.
	install -m 0755 "${ROOT_DIR}/packaging/openwrt/aegiswol.init" "${sdk}/aegiswol.init"
	install -m 0644 "${ROOT_DIR}/packaging/openwrt/aegiswol.config" "${sdk}/aegiswol.config"
	install -m 0755 "$bin_path" "${sdk}/files/aegiswol-client"

	local out_tar="${out_dir}/${pkg_base}.tar.gz"
	make_tar_gz "$stage_root" "$pkg_base" "$out_tar"
	rm -rf "$stage_root"
	echo "$out_tar"
}
