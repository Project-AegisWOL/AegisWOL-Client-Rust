# OpenWrt package Makefile for AegisWOL Client Rust
# Suitable for OpenWrt SDK / Feeds (ARM32, ARM64, x86_64)

include $(TOPDIR)/rules.mk

PKG_NAME:=aegiswol-client
PKG_VERSION:=0.2.0
PKG_RELEASE:=1

PKG_LICENSE:=MIT
PKG_MAINTAINER:=AegisWOL Maintainers

include $(INCLUDE_DIR)/package.mk

define Package/aegiswol-client
  SECTION:=net
  CATEGORY:=Network
  TITLE:=AegisWOL v1 Wake-on-LAN device client (Rust)
endef

define Package/aegiswol-client/description
  Lightweight zero-wall-clock Wake-on-LAN device client implementing
  the AegisWOL v1 ChaCha20-Poly1305 AEAD long-poll protocol.
endef

define Package/aegiswol-client/conffiles
/etc/config/aegiswol
/etc/aegiswol/
endef

# Prebuilt static musl binary packaging helper:
# Place the target binary at ./files/aegiswol-client before running make package/aegiswol-client/compile
define Build/Compile
	true
endef

define Package/aegiswol-client/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) ./files/aegiswol-client $(1)/usr/bin/aegiswol-client
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./aegiswol.init $(1)/etc/init.d/aegiswol
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./aegiswol.config $(1)/etc/config/aegiswol
	$(INSTALL_DIR) $(1)/etc/aegiswol
	chmod 0700 $(1)/etc/aegiswol
endef

$(eval $(call BuildPackage,aegiswol-client))
