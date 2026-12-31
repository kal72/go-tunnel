#!/usr/bin/env bash
set -euo pipefail

# Packages GoTunnel.app into a clean, minimalist drag-and-drop macOS DMG installer.
# Usage: ./scripts/desktop/package-macos-dmg.sh <app_path> <output_dmg> [volume_name]

APP_PATH="${1:-build/bin/gotunnel-desktop.app}"
OUTPUT_DMG="${2:-downloads/GoTunnel-macos-arm64.dmg}"
VOLUME_NAME="${3:-GoTunnel}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BG_IMAGE="${SCRIPT_DIR}/dmg-bg.png"

if [[ ! -d "$APP_PATH" ]]; then
  echo "Error: App bundle not found at $APP_PATH" >&2
  exit 1
fi

STAGING_DIR="$(mktemp -d)"
RW_DMG="$(mktemp -u).dmg"
MOUNT_DIR=""
cleanup() {
  if [[ -n "$MOUNT_DIR" && -d "$MOUNT_DIR" ]]; then
    hdiutil detach "$MOUNT_DIR" -force >/dev/null 2>&1 || true
  fi
  rm -rf "$STAGING_DIR" "$RW_DMG"
}
trap cleanup EXIT

# Stage app bundle and /Applications shortcut only (clean Finder view)
cp -R "$APP_PATH" "$STAGING_DIR/GoTunnel.app"
ln -s /Applications "$STAGING_DIR/Applications"

# Set macOS app category (Developer Tools) so GoTunnel appears under the proper category
# in macOS Apps/Launchpad/Spotlight. Must run BEFORE codesign so the bundle seal stays valid.
INFO_PLIST="$STAGING_DIR/GoTunnel.app/Contents/Info.plist"
if [[ -f "$INFO_PLIST" && -x /usr/libexec/PlistBuddy ]]; then
  /usr/libexec/PlistBuddy -c "Set :LSApplicationCategoryType public.app-category.developer-tools" "$INFO_PLIST" 2>/dev/null \
    || /usr/libexec/PlistBuddy -c "Add :LSApplicationCategoryType string public.app-category.developer-tools" "$INFO_PLIST"
  /usr/libexec/PlistBuddy -c "Set :CFBundleDisplayName GoTunnel" "$INFO_PLIST" 2>/dev/null \
    || /usr/libexec/PlistBuddy -c "Add :CFBundleDisplayName string GoTunnel" "$INFO_PLIST"
fi

# Ad-hoc sign when not already signed with a Developer ID certificate so Apple Silicon
# validates bundle integrity (avoids "app is damaged" errors).
if command -v codesign >/dev/null 2>&1; then
  CODESIGN_INFO="$(codesign --display --verbose=2 "$STAGING_DIR/GoTunnel.app" 2>&1 || true)"
  if ! grep -q "Authority=" <<<"$CODESIGN_INFO"; then
    echo "Ad-hoc signing GoTunnel.app..."
    codesign --force --deep --sign - "$STAGING_DIR/GoTunnel.app"
    codesign --verify --deep --strict "$STAGING_DIR/GoTunnel.app"
  else
    echo "GoTunnel.app already signed with a certificate; skipping ad-hoc signing."
  fi
fi

if [[ -f "$BG_IMAGE" ]]; then
  mkdir -p "$STAGING_DIR/.background"
  cp "$BG_IMAGE" "$STAGING_DIR/.background/dmg-bg.png"
fi

# Custom mounted disk icon from built app bundle
APP_ICNS="${APP_PATH}/Contents/Resources/iconfile.icns"
if [[ -f "$APP_ICNS" ]]; then
  cp "$APP_ICNS" "$STAGING_DIR/.VolumeIcon.icns"
fi

# Create temporary read-write DMG so Finder saves .DS_Store
echo "==> Creating temporary read-write DMG..."
hdiutil create \
  -volname "$VOLUME_NAME" \
  -srcfolder "$STAGING_DIR" \
  -ov \
  -format UDRW \
  "$RW_DMG" >/dev/null

echo "==> Attaching temporary DMG..."
MOUNT_INFO="$(hdiutil attach -readwrite -noverify -noautoopen "$RW_DMG")"
MOUNT_DIR="$(echo "$MOUNT_INFO" | awk '/\/Volumes\// {print substr($0, index($0, "/Volumes/"))}' | head -n1)"

if [[ -n "$MOUNT_DIR" ]]; then
  if [[ -d "$MOUNT_DIR/.background" ]]; then
    chflags hidden "$MOUNT_DIR/.background" 2>/dev/null || true
  fi
  if [[ -f "$MOUNT_DIR/.VolumeIcon.icns" ]] && command -v SetFile >/dev/null 2>&1; then
    SetFile -c icnC "$MOUNT_DIR/.VolumeIcon.icns" 2>/dev/null || true
    SetFile -a C "$MOUNT_DIR" 2>/dev/null || true
    chflags hidden "$MOUNT_DIR/.VolumeIcon.icns" 2>/dev/null || true
  fi

  if [[ "${SKIP_FINDER_LAYOUT:-0}" == "1" ]]; then
    echo "==> Skipping Finder layout styling (SKIP_FINDER_LAYOUT=1)"
  else
    echo "==> Applying Finder DMG layout (max 25s timeout)..."
    TMP_APPLESCRIPT="$(mktemp)"
    cat > "$TMP_APPLESCRIPT" <<APPLESCRIPT
with timeout of 20 seconds
  tell application "Finder"
    tell disk "$VOLUME_NAME"
      open
      set current view of container window to icon view
      set toolbar visible of container window to false
      set statusbar visible of container window to false
      set the bounds of container window to {300, 200, 900, 560}
      set viewOptions to the icon view options of container window
      set arrangement of viewOptions to not arranged
      set icon size of viewOptions to 104
      set text size of viewOptions to 13
      set label position of viewOptions to bottom
      set shows item info of viewOptions to false
      set background picture of viewOptions to file ".background:dmg-bg.png"
      set position of item "GoTunnel.app" of container window to {170, 162}
      set position of item "Applications" of container window to {430, 162}
      try
        set sidebar width of container window to 0
      end try
      close
      open
      update without registering applications
      delay 2
    end tell
  end tell
end timeout
APPLESCRIPT
    # Use perl alarm as a hard timeout because macOS lacks GNU timeout and Finder can hang in headless CI.
    perl -e 'alarm 25; exec @ARGV' osascript "$TMP_APPLESCRIPT" \
      || echo "Warning: Finder layout styling skipped or timed out (headless environment)"
    rm -f "$TMP_APPLESCRIPT"
  fi
fi

echo "==> Detaching temporary DMG..."
sync
sleep 1
hdiutil detach "$MOUNT_DIR" >/dev/null || hdiutil detach -force "$MOUNT_DIR" >/dev/null
MOUNT_DIR=""

echo "==> Compressing final DMG..."
mkdir -p "$(dirname "$OUTPUT_DMG")"
rm -f "$OUTPUT_DMG"
hdiutil convert "$RW_DMG" -format UDZO -imagekey zlib-level=6 -o "$OUTPUT_DMG" >/dev/null

echo "Created macOS installer: $OUTPUT_DMG"
