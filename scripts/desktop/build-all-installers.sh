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
BUILD_DIR="${ROOT_DIR}/build"
ASSETS_DIR="${DESKTOP_DIR}/assets"
OUT_DIR="${ROOT_DIR}/downloads"
mkdir -p "$BUILD_DIR"
cp "${ASSETS_DIR}/appicon.png" "${BUILD_DIR}/appicon.png"
VERSION="${VERSION:-dev}"
SERVER_URL="${SERVER_URL:-}"
LDFLAGS=""
if [[ -n "$VERSION" ]]; then
  LDFLAGS="-X main.desktopVersion=${VERSION}"
fi
if [[ -n "$SERVER_URL" ]]; then
  LDFLAGS="${LDFLAGS:+${LDFLAGS} }-X main.defaultServerURL=${SERVER_URL}"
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
    "${BUILD_DIR}/bin/gotunnel-desktop.app" \
    "${OUT_DIR}/GoTunnel-macos-${arch}.dmg" \
    "GoTunnel"
  BUILT+=("GoTunnel-macos-${arch}.dmg")
}

build_windows_nsis() {
  if ! command -v makensis >/dev/null 2>&1; then
    SKIPPED+=("GoTunnel-windows-amd64-setup.exe (install NSIS first: macOS 'brew install nsis', Ubuntu 'sudo apt install nsis')")
    SKIPPED+=("GoTunnel-windows-386-setup.exe (install NSIS first: macOS 'brew install nsis', Ubuntu 'sudo apt install nsis')")
    return
  fi
  local bin_dir="${BUILD_DIR}/bin"
  mkdir -p "$bin_dir"

  # Cache per-architecture official wintun.dll files so amd64 and x86 never overwrite each other.
  if [[ ! -f "${bin_dir}/wintun-amd64.dll" || ! -f "${bin_dir}/wintun-x86.dll" ]]; then
    echo "    Downloading official wintun.dll (amd64 & x86)..."
    if curl -fsSL https://www.wintun.net/builds/wintun-0.14.1.zip -o /tmp/wintun.zip; then
      unzip -p /tmp/wintun.zip wintun/bin/amd64/wintun.dll > "${bin_dir}/wintun-amd64.dll" || true
      unzip -p /tmp/wintun.zip wintun/bin/x86/wintun.dll > "${bin_dir}/wintun-x86.dll" || true
      rm -f /tmp/wintun.zip
    else
      echo "    [Warning] Could not download wintun.dll archive"
    fi
  fi

  # 1. Windows amd64 (x64)
  echo "==> Building Windows Desktop (amd64) NSIS Setup Installer..."
  if [[ -f "${bin_dir}/wintun-amd64.dll" ]]; then
    cp "${bin_dir}/wintun-amd64.dll" "${bin_dir}/wintun.dll"
  fi
  (cd "$DESKTOP_DIR" && wails build -platform windows/amd64 -nsis ${LDFLAGS:+-ldflags "$LDFLAGS"})
  local nsi="${BUILD_DIR}/windows/installer/project.nsi"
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

  # 2. Windows 386 (x86 32-bit) — Wails v2 built-in -nsis skips 386, so invoke dedicated NSIS script.
  echo "==> Building Windows Desktop (386 / x86) NSIS Setup Installer..."
  (cd "$DESKTOP_DIR" && wails build -platform windows/386 -nsis ${LDFLAGS:+-ldflags "$LDFLAGS"})
  local vi_ver="0.0.0.0"
  local clean_ver="${VERSION#desktop-v}"
  clean_ver="${clean_ver#v}"
  if [[ "$clean_ver" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+) ]]; then
    vi_ver="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}.${BASH_REMATCH[3]}.0"
  fi
  local nsi_args=(
    "-DARG_BINARY=${bin_dir}/GoTunnel.exe"
    "-DARG_VERSION=${VERSION}"
    "-DARG_VI_VERSION=${vi_ver}"
    "-DARG_OUT=${OUT_DIR}/GoTunnel-windows-386-setup.exe"
  )
  if [[ -f "${bin_dir}/wintun-x86.dll" ]]; then
    nsi_args+=("-DARG_WINTUN=${bin_dir}/wintun-x86.dll")
  fi
  if [[ -f "${BUILD_DIR}/windows/icon.ico" ]]; then
    nsi_args+=("-DARG_ICON=${BUILD_DIR}/windows/icon.ico")
  fi
  if [[ -f "${BUILD_DIR}/windows/installer/tmp/MicrosoftEdgeWebview2Setup.exe" ]]; then
    nsi_args+=("-DARG_WEBVIEW2_SETUP=${BUILD_DIR}/windows/installer/tmp/MicrosoftEdgeWebview2Setup.exe")
  fi
  if makensis "${nsi_args[@]}" "${ROOT_DIR}/scripts/desktop/windows-x86-installer.nsi"; then
    BUILT+=("GoTunnel-windows-386-setup.exe")
  else
    SKIPPED+=("GoTunnel-windows-386-setup.exe (makensis failed)")
  fi
}

build_linux_packages() {
  local arch="$1"
  echo "==> Building Linux Desktop (${arch})..."
  (cd "$DESKTOP_DIR" && wails build -platform "linux/${arch}" -tags webkit2_41 ${LDFLAGS:+-ldflags "$LDFLAGS"})
  if command -v dpkg-deb >/dev/null 2>&1; then
    "${ROOT_DIR}/scripts/desktop/package-linux-deb.sh" \
      "${BUILD_DIR}/bin/GoTunnel" \
      "${ASSETS_DIR}/appicon.png" \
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
