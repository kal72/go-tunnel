#!/usr/bin/env bash
set -euo pipefail

# Packages a Linux GoTunnel desktop binary into a .deb installer package.
# Usage: ./scripts/desktop/package-linux-deb.sh <binary_path> <icon_path> <arch> <version> <output_deb>

BIN_PATH="${1:?binary path required}"
ICON_PATH="${2:?icon path required}"
DEB_ARCH="${3:?deb arch required (amd64|arm64)}"
VERSION="${4:-0.1.0}"
OUTPUT_DEB="${5:?output deb path required}"

# Strip leading 'v' or 'desktop-v' prefix so Debian version policy is satisfied
VERSION="${VERSION#desktop-v}"
VERSION="${VERSION#v}"
# Debian package versions must start with a digit (e.g. "dev" -> "0.0.0~dev").
if [[ ! "$VERSION" =~ ^[0-9] ]]; then
  SANITIZED_SUFFIX="$(echo "$VERSION" | tr -c 'A-Za-z0-9.+~-' '-' | sed 's/^-*//;s/-*$//')"
  VERSION="0.0.0~${SANITIZED_SUFFIX:-dev}"
fi

PKG_DIR="$(mktemp -d)"
trap 'rm -rf "$PKG_DIR"' EXIT

mkdir -p \
  "$PKG_DIR/DEBIAN" \
  "$PKG_DIR/usr/bin" \
  "$PKG_DIR/usr/share/applications" \
  "$PKG_DIR/usr/share/icons/hicolor/512x512/apps"

install -m 0755 "$BIN_PATH" "$PKG_DIR/usr/bin/gotunnel-desktop"
install -m 0644 "$ICON_PATH" "$PKG_DIR/usr/share/icons/hicolor/512x512/apps/gotunnel-desktop.png"

cat > "$PKG_DIR/usr/share/applications/gotunnel-desktop.desktop" <<'DESKTOP'
[Desktop Entry]
Name=GoTunnel
Comment=Self-hosted tunneling gateway & private LAN VPN client
Exec=/usr/bin/gotunnel-desktop
Icon=gotunnel-desktop
Terminal=false
Type=Application
Categories=Network;Utility;
DESKTOP

cat > "$PKG_DIR/DEBIAN/control" <<CONTROL
Package: gotunnel-desktop
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${DEB_ARCH}
Depends: libgtk-3-0, libwebkit2gtk-4.1-0 | libwebkit2gtk-4.0-37
Maintainer: GoTunnel <noreply@gotunnel.local>
Description: GoTunnel Desktop Client
 GUI client for GoTunnel reverse tunneling, TCP port forwarding,
 and private LAN sharing (Proxy & transparent TUN VPN).
CONTROL

mkdir -p "$(dirname "$OUTPUT_DEB")"
rm -f "$OUTPUT_DEB"
dpkg-deb --build "$PKG_DIR" "$OUTPUT_DEB"

echo "Created Debian installer: $OUTPUT_DEB"
