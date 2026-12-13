#!/usr/bin/env bash
# Builds the universal macOS app, then the .pkg and .dmg installers into dist/.
set -euo pipefail
cd "$(dirname "$0")/.."

APP_NAME="ESP32-S3 Key PIN Manager"
BUNDLE_ID="com.dennislee928.esp32s3keypin"
VERSION="${VERSION:-$(sed -n 's/.*"productVersion": *"\([^"]*\)".*/\1/p' wails.json)}"
WAILS="${WAILS:-$(command -v wails || echo "$(go env GOPATH)/bin/wails")}"
OUT="dist"
APP="build/bin/${APP_NAME}.app"

export MACOSX_DEPLOYMENT_TARGET=13.0
export CGO_CFLAGS="-mmacosx-version-min=13.0" CGO_LDFLAGS="-mmacosx-version-min=13.0"

"$WAILS" build -platform darwin/universal -trimpath -clean -ldflags "-s -w"
# Ad-hoc signature (no Developer ID available). Replace "-" with a Developer ID to distribute widely.
codesign --force --deep --sign "${CODESIGN_IDENTITY:--}" "$APP"

rm -rf "$OUT" && mkdir -p "$OUT"
BASE="ESP32-S3-Key-PIN-Manager-${VERSION}-macos-universal"

# .pkg: installs the app into /Applications.
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/root/Applications"
ditto "$APP" "$STAGE/root/Applications/${APP_NAME}.app"
pkgbuild --analyze --root "$STAGE/root" "$STAGE/components.plist"
plutil -replace 0.BundleIsRelocatable -bool NO "$STAGE/components.plist"
pkgbuild --root "$STAGE/root" --component-plist "$STAGE/components.plist" --identifier "$BUNDLE_ID" \
  --version "$VERSION" --install-location / "$STAGE/component.pkg"
productbuild --package "$STAGE/component.pkg" --identifier "$BUNDLE_ID.installer" --version "$VERSION" \
  "$OUT/${BASE}.pkg"

# .dmg: drag-to-Applications disk image.
mkdir -p "$STAGE/dmg"
ditto "$APP" "$STAGE/dmg/${APP_NAME}.app"
ln -s /Applications "$STAGE/dmg/Applications"
hdiutil create -volname "$APP_NAME" -srcfolder "$STAGE/dmg" -fs HFS+ -format UDZO -ov "$OUT/${BASE}.dmg"

ls -lh "$OUT"
