# OS module: Debian / Ubuntu Linux (systemd + native .deb & .tar.gz)

OS_ID="debian"
OS_DESC="Debian / Ubuntu Linux (systemd + .deb)"
OS_SUPPORTED_ARCHES=(arm32 arm64 x64)

os_resolve_rust_target() {
	echo "$ARCH_DEFAULT_RUST_TARGET"
}

os_package() {
	local arch_id="$1"
	local _rust_target="$2"
	local bin_path="$3"
	local version="$4"
	local tls_suffix="$5"
	local out_dir="$6"

	local pkg_base="aegiswol-client-${version}-debian-${arch_id}${tls_suffix}"
	local stage_root
	stage_root="$(mktemp -d)"
	local stage="${stage_root}/${pkg_base}"

	# 1. Portable Debian tarball bundle
	mkdir -p "$stage"
	install -m 0755 "$bin_path" "${stage}/aegiswol-client"
	install -m 0644 "${ROOT_DIR}/packaging/debian/aegiswol-client.service" "${stage}/aegiswol-client.service"
	install -m 0644 "${ROOT_DIR}/config.example.conf" "${stage}/client.conf.example"
	install -m 0755 "${ROOT_DIR}/packaging/debian/install.sh" "${stage}/install.sh"

	local out_tar="${out_dir}/${pkg_base}.tar.gz"
	make_tar_gz "$stage_root" "$pkg_base" "$out_tar"
	echo "$out_tar"

	# 2. Native .deb package (built with standard ar + tar + gzip; zero dpkg-deb dependency)
	if command -v ar >/dev/null 2>&1 && [ -n "${ARCH_DEBIAN_NAME:-}" ]; then
		local deb_ver="${version}"
		if [ -n "$tls_suffix" ]; then
			deb_ver="${version}+${tls_suffix#-}"
		fi
		local deb_root="${stage_root}/deb"
		local data_dir="${deb_root}/data"
		local ctrl_dir="${deb_root}/control"

		mkdir -p \
			"${data_dir}/usr/bin" \
			"${data_dir}/lib/systemd/system" \
			"${data_dir}/etc/aegiswol" \
			"${ctrl_dir}"

		install -m 0755 "$bin_path" "${data_dir}/usr/bin/aegiswol-client"
		install -m 0644 "${ROOT_DIR}/packaging/debian/aegiswol-client.service" \
			"${data_dir}/lib/systemd/system/aegiswol-client.service"
		install -m 0644 "${ROOT_DIR}/config.example.conf" \
			"${data_dir}/etc/aegiswol/client.conf.example"

		local installed_kb
		installed_kb="$(du -sk "$data_dir" | awk '{print $1}')"

		cat > "${ctrl_dir}/control" <<EOF
Package: aegiswol-client
Version: ${deb_ver}
Section: net
Priority: optional
Architecture: ${ARCH_DEBIAN_NAME}
Installed-Size: ${installed_kb}
Maintainer: AegisWOL Maintainers <aegiswol@localhost>
Description: AegisWOL v1 Wake-on-LAN device client (Rust)
 Lightweight, static, zero-wall-clock Wake-on-LAN device client implementing
 the AegisWOL v1 ChaCha20-Poly1305 AEAD long-poll protocol.
EOF
		install -m 0755 "${ROOT_DIR}/packaging/debian/postinst" "${ctrl_dir}/postinst"
		install -m 0755 "${ROOT_DIR}/packaging/debian/prerm" "${ctrl_dir}/prerm"
		install -m 0755 "${ROOT_DIR}/packaging/debian/postrm" "${ctrl_dir}/postrm"

		printf '2.0\n' > "${deb_root}/debian-binary"
		make_tar_gz "$ctrl_dir" "." "${deb_root}/control.tar.gz"
		make_tar_gz "$data_dir" "." "${deb_root}/data.tar.gz"

		local out_deb="${out_dir}/aegiswol-client_${deb_ver}_${ARCH_DEBIAN_NAME}.deb"
		rm -f "$out_deb"
		(cd "$deb_root" && ar rcs "$out_deb" debian-binary control.tar.gz data.tar.gz)
		echo "$out_deb"
	fi

	rm -rf "$stage_root"
}
