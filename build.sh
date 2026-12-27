#!/bin/bash
# Build "IP Guard.app" (universal: Apple Silicon + Intel). It was called IP Locator until 2026-12-13.
#   ./build.sh           install into ~/Applications and open it
#   ./build.sh --login   same, and start it at login
#   ./build.sh --dist    only make dist/IP-Guard-<version>.dmg and .zip for a GitHub release
set -euo pipefail
cd "$(dirname "$0")"

NAME="IP Guard"
VERSION="${IPGUARD_VERSION:-2.6.1}"  # releases get theirs from .github/workflows/release.yml
FINAL="$HOME/Applications/$NAME.app"
BUILD="$(mktemp -d)"
# Assemble in a temp folder, then swap: overwriting a signed binary in place makes macOS kill it.
APP="$BUILD/$NAME.app"
trap 'rm -rf "$BUILD"' EXIT

mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
for arch in arm64 x86_64; do
  swiftc -O -swift-version 5 -target "$arch-apple-macos13.0" main.swift VPN/*.swift -o "$BUILD/IPGuard-$arch"
done
lipo -create "$BUILD/IPGuard-arm64" "$BUILD/IPGuard-x86_64" -output "$APP/Contents/MacOS/IPGuard"
# Keychain reader: the binary kept in the repo, never rebuilt here (see keychain/build.sh).
[[ "$(shasum -a 256 keychain/IPGuardKeychain.c | awk '{print $1}')" == "$(cat keychain/IPGuardKeychain.c.sha256)" ]] || {
  echo "build: keychain/IPGuardKeychain.c changed; run keychain/build.sh (everyone is asked once more)" >&2; exit 1; }
cp keychain/IPGuardKeychain "$APP/Contents/MacOS/IPGuardKeychain"
# Firewall helper for "Block Internet in Iran"; the app installs it as root on first use.
install -m 755 firewall.sh "$APP/Contents/Resources/iplocator-firewall"
# VPN: openconnect for Apple Silicon and macOS 15 with its libraries, and the root helper that runs its
# root-owned copy. (On Intel or older macOS the app says the VPN needs a newer Mac.)
./bundle-openconnect.sh "$APP/Contents/Resources/openconnect"
install -m 755 iplocator-vpn-root "$APP/Contents/Resources/openconnect/iplocator-vpn-root"
tests/check-bundle.sh "$APP/Contents/Resources/openconnect" || { echo "build: bundled openconnect failed its check" >&2; exit 1; }

# Icon: render 1024px PNG, then every size macOS wants, then .icns.
swiftc -O icon.swift -o "$BUILD/mkicon" 2>/dev/null
"$BUILD/mkicon" icon.png >/dev/null
SET="$BUILD/AppIcon.iconset"
mkdir -p "$SET"
for s in 16 32 128 256 512; do
  sips -z $s $s icon.png --out "$SET/icon_${s}x${s}.png" >/dev/null
  sips -z $((s*2)) $((s*2)) icon.png --out "$SET/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns "$SET" -o "$APP/Contents/Resources/AppIcon.icns"

cat > "$APP/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>$NAME</string>
  <key>CFBundleDisplayName</key><string>$NAME</string>
  <key>CFBundleIdentifier</key><string>local.ipguard</string>
  <key>CFBundleExecutable</key><string>IPGuard</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>LSUIElement</key><true/>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>NSCameraUsageDescription</key><string>To scan the QR code of your VPN's 2FA secret.</string>
  <!-- ip-api.com only answers over plain HTTP; the country lookup is all that goes there. -->
  <key>NSAppTransportSecurity</key><dict>
    <!-- the VPN sign-in hands its token to openconnect on http://localhost:29786 -->
    <key>NSAllowsLocalNetworking</key><true/>
    <key>NSExceptionDomains</key><dict>
      <key>ip-api.com</key><dict><key>NSExceptionAllowsInsecureHTTPLoads</key><true/></dict>
    </dict>
  </dict>
</dict></plist>
EOF
codesign --force --sign - "$APP" >/dev/null 2>&1 || true
# Signing the app must leave the reader as it is, or macOS would ask for the Keychain again.
cdhash() { codesign -dvvv "$1" 2>&1 | awk -F= '/^CDHash=/{print $2}'; }
[[ "$(cdhash "$APP/Contents/MacOS/IPGuardKeychain")" == "$(cdhash keychain/IPGuardKeychain)" ]] || {
  echo "build: the Keychain reader changed while signing the app" >&2; exit 1; }

if [[ "${1:-}" == "--dist" || "${1:-}" == "--zip" ]]; then
  mkdir -p dist
  ZIP="dist/IP-Guard-$VERSION.zip"
  rm -f "$ZIP"
  ditto -c -k --keepParent "$APP" "$ZIP"  # ditto keeps the bundle's signature and attributes
  echo "Built $ZIP"

  # DMG: the app next to a shortcut to Applications, to drag it in.
  DMG="dist/IP-Guard-$VERSION.dmg"
  STAGE="$BUILD/dmg"
  mkdir -p "$STAGE"
  ditto "$APP" "$STAGE/$NAME.app"
  ln -s /Applications "$STAGE/Applications"
  rm -f "$DMG"
  hdiutil create -quiet -volname "$NAME" -srcfolder "$STAGE" -fs HFS+ -format UDZO -ov "$DMG"
  echo "Built $DMG"
  exit 0
fi

mkdir -p "$(dirname "$FINAL")"
rm -rf "$FINAL"
mv "$APP" "$FINAL"
APP="$FINAL"
touch "$APP"  # make Finder pick up the new icon
echo "Built $APP"

# Restart it (every running copy) so the new build is what runs.
pkill -f "$NAME.app/Contents/MacOS/IPGuard" 2>/dev/null || true
# The build under its old name (settings move over on first launch).
if [[ -d "$HOME/Applications/IP Locator.app" ]]; then
  pkill -f "IP Locator.app/Contents/MacOS/IPLocator" 2>/dev/null || true
  mv "$HOME/Applications/IP Locator.app" "$HOME/.Trash/IP Locator $(date +%H%M%S).app"
  launchctl bootout "gui/$(id -u)/local.iplocator" 2>/dev/null || true
  rm -f "$HOME/Library/LaunchAgents/local.iplocator.plist"
fi
launchctl kickstart "gui/$(id -u)/local.ipguard" 2>/dev/null || open "$APP"

if [[ "${1:-}" == "--login" ]]; then
  PLIST="$HOME/Library/LaunchAgents/local.ipguard.plist"
  cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>local.ipguard</string>
  <key>ProgramArguments</key><array><string>$APP/Contents/MacOS/IPGuard</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
</dict></plist>
EOF
  launchctl bootout "gui/$(id -u)/local.ipguard" 2>/dev/null || true
  launchctl bootstrap "gui/$(id -u)" "$PLIST"
  echo "Starts at login (LaunchAgent installed)"
fi
