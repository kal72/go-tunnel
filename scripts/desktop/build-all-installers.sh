#!/usr/bin/env bash
set -euo pipefail

# Unified builder for GoTunnel Desktop GUI installers into ./downloads/.
# Builds every installer supported by the current host OS and installed tools:
#   - macOS host: macOS .dmg (arm64/amd64) + Windows NSIS .exe (if makensis is installed)
#   - Linux host: Linux .deb + .AppImage (x64) + Windows NSIS .exe (if makensis is installed)
# For full cross-OS matrix builds (including Linux WebKitGTK), push a desktop-v* tag
# or run .github/workflows/release-desktop.yaml in GitHub Actions.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DESKTOP_DIR="${ROOT_DIR}/cmd/desktop"
OUT_DIR="${ROOT_DIR}/downloads"
VERSION="${VERSION:-0.1.0}"
SERVER_URL="${SERVER_URL:-}"
LDFLAGS=""
if [[ -n "$VERSION" && "$VERSION" != "dev" ]]; then
  LDFLAGS="-X main.desktopVersion=${VERSION}"
  if [[ -n "$SERVER_URL" ]]; then
    LDFLAGS="${LDFLAGS} -X main.defaultServerURL=${SERVER_URL}"
  fi
fi
HOST_OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
HOST_ARCH="$(go env GOARCH)"
BUILT=()
SKIPPED=()

mkdir -p "$OUT_DIR"

if ! command -v wails >/dev/null 2>&1; then
  echo "Error: wails CLI not found. Install with: go install github.com/wailsapp/wails/v2/cmd/wails@v2.15.0" >&2
  exit 1
fi

build_macos_dmg() {
  local arch="$1"
  echo "==> Building macOS Desktop (${arch}) .dmg..."
  (cd "$DESKTOP_DIR" && wails build -platform "darwin/${arch}" ${LDFLAGS:+-ldflags "$LDFLAGS"})
  "${ROOT_DIR}/scripts/desktop/package-macos-dmg.sh" \
    "${DESKTOP_DIR}/build/bin/gotunnel-desktop.app" \
    "${OUT_DIR}/GoTunnel-macos-${arch}.dmg" \
    "GoTunnel"
  BUILT+=("GoTunnel-macos-${arch}.dmg")
}

build_windows_nsis() {
  if ! command -v makensis >/dev/null 2>&1; then
    SKIPPED+=("GoTunnel-windows-amd64-setup.exe (install NSIS first: macOS 'brew install nsis', Ubuntu 'sudo apt install nsis')")
    return
  fi
  echo "==> Building Windows Desktop (amd64) NSIS Setup Installer..."
  local bin_dir="${DESKTOP_DIR}/build/bin"
  mkdir -p "$bin_dir"
  if [[ ! -f "${bin_dir}/wintun.dll" ]]; then
    echo "    Downloading official wintun.dll..."
    (curl -fsSL https://www.wintun.net/builds/wintun-0.14.1.zip -o /tmp/wintun.zip \
      && unzip -p /tmp/wintun.zip wintun/bin/amd64/wintun.dll > "${bin_dir}/wintun.dll" \
      && rm -f /tmp/wintun.zip) || echo "    [Warning] Could not download wintun.dll"
  fi
  (cd "$DESKTOP_DIR" && wails build -platform windows/amd64 -nsis ${LDFLAGS:+-ldflags "$LDFLAGS"})
  local nsi="${DESKTOP_DIR}/build/windows/installer/project.nsi"
  if [[ -f "$nsi" && -f "${bin_dir}/wintun.dll" ]] && ! grep -q "wintun.dll" "$nsi"; then
    # Inject wintun.dll right after the main executable so Setup installs it alongside GoTunnel.exe
    sed -i.bak 's|File "${ARG_WAILS_AMD64_BINARY}"|File "${ARG_WAILS_AMD64_BINARY}"\n    File "..\\..\\bin\\wintun.dll"|g' "$nsi"
    rm -f "${nsi}.bak"
    makensis -DARG_WAILS_AMD64_BINARY='..\..\bin\GoTunnel.exe' "$nsi"
  fi
  local installer
  installer="$(find "$bin_dir" -maxdepth 1 -name '*-installer.exe' | head -n1 || true)"
  if [[ -n "$installer" ]]; then
    cp "$installer" "${OUT_DIR}/GoTunnel-windows-amd64-setup.exe"
    BUILT+=("GoTunnel-windows-amd64-setup.exe")
  else
    SKIPPED+=("GoTunnel-windows-amd64-setup.exe (NSIS output not found)")
  fi
}

build_linux_packages() {
  local arch="$1"
  echo "==> Building Linux Desktop (${arch})..."
  (cd "$DESKTOP_DIR" && wails build -platform "linux/${arch}" -tags webkit2_41 ${LDFLAGS:+-ldflags "$LDFLAGS"})
  if command -v dpkg-deb >/dev/null 2>&1; then
    "${ROOT_DIR}/scripts/desktop/package-linux-deb.sh" \
      "${DESKTOP_DIR}/build/bin/GoTunnel" \
      "${DESKTOP_DIR}/build/appicon.png" \
      "$arch" \
      "$VERSION" \
      "${OUT_DIR}/GoTunnel-linux-${arch}.deb"
    BUILT+=("GoTunnel-linux-${arch}.deb")
  else
    SKIPPED+=("GoTunnel-linux-${arch}.deb (dpkg-deb not found)")
  fi
}

case "$HOST_OS" in
  darwin)
    if [[ "${ALL_ARCH:-0}" == "1" ]]; then
      build_macos_dmg arm64
      build_macos_dmg amd64
    else
      build_macos_dmg "$HOST_ARCH"
    fi
    build_windows_nsis
    SKIPPED+=("GoTunnel-linux-*.deb / .AppImage (requires Linux WebKitGTK — build on Linux or via GitHub Actions 'release-desktop.yaml')")
    ;;
  linux)
    build_linux_packages "$HOST_ARCH"
    build_windows_nsis
    SKIPPED+=("GoTunnel-macos-*.dmg (requires macOS SDK + hdiutil — build on macOS or via GitHub Actions 'release-desktop.yaml')")
    ;;
  *)
    echo "Unsupported host OS for automated local packaging: $HOST_OS" >&2
    exit 1
    ;;
esac

echo ""
echo "=== Desktop Installer Build Summary ==="
if [[ ${#BUILT[@]} -gt 0 ]]; then
  echo "Built in ${OUT_DIR}/:"
  for f in "${BUILT[@]}"; do
    echo "  [OK]   $f"
  done
fi
if [[ ${#SKIPPED[@]} -gt 0 ]]; then
  echo "Skipped:"
  for s in "${SKIPPED[@]}"; do
    echo "  [SKIP] $s"
  done
fi
