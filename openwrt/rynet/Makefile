include $(TOPDIR)/rules.mk

PKG_NAME:=rynet
PKG_VERSION:=0.1.0
PKG_RELEASE:=1

PKG_LICENSE:=GPL-3.0-or-later
PKG_MAINTAINER:=ryNet OpenWrt

include $(INCLUDE_DIR)/package.mk

define Package/rynet
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Web Servers/Proxies
  TITLE:=ryNet lightweight Rust proxy core for OpenWrt (TPROXY)
  URL:=https://rynet.app/
  DEPENDS:=+kmod-nft-tproxy +kmod-nft-socket +ip-full +nftables-json +ca-bundle +ucode +ucode-mod-uci +ucode-mod-fs
endef

define Package/rynet/description
  Lightweight transparent proxy daemon built on the ryNet Rust core.
  Supports VLESS (REALITY/TLS/Vision/XHTTP/gRPC/WS), VMess, Trojan,
  Hysteria 2, Shadowsocks, selective subnet/SNI/QUIC routing,
  per-device routing, and subscriptions with minimal flash footprint.
endef

define Package/rynet/conffiles
/etc/config/rynet
/etc/rynet/
endef

define Build/Compile
	cd $(CURDIR)/../../core && \
	cargo build --profile openwrt --target $(RUST_TARGET) -p rv-openwrt
endef

define Package/rynet/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(CURDIR)/../../core/target/$(RUST_TARGET)/openwrt/rynetd $(1)/usr/bin/rynetd
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/rynet.config $(1)/etc/config/rynet
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/rynet.init $(1)/etc/init.d/rynet
	$(INSTALL_DIR) $(1)/etc/hotplug.d/iface
	$(INSTALL_BIN) ./files/rynet.hotplug $(1)/etc/hotplug.d/iface/95-rynet
	$(INSTALL_DIR) $(1)/usr/share/rynet
	$(INSTALL_BIN) ./files/uci2json.uc $(1)/usr/share/rynet/uci2json.uc
	$(INSTALL_BIN) ./files/sub-update.uc $(1)/usr/share/rynet/sub-update.uc
	$(INSTALL_DIR) $(1)/etc/rynet/subs
	$(INSTALL_DIR) $(1)/etc/rynet/plugins
endef

$(eval $(call BuildPackage,rynet))
