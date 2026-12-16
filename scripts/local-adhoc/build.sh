#!/bin/bash
#
# Local personal build of KeePassium Pro for macOS (Mac Catalyst),
# ad-hoc signed — no Apple Developer account required.
#
# Usage: ./scripts/local-adhoc/build.sh
# Output: ~/Applications/KeePassium Pro.app (override with OUT_DIR=...)
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
BUILD_DIR="${BUILD_DIR:-$REPO_ROOT/build-local}"
DERIVED_DATA="$BUILD_DIR/DerivedData"
OUT_DIR="${OUT_DIR:-$HOME/Applications}"
APP_NAME="KeePassium Pro"
PRODUCTS_DIR="$DERIVED_DATA/Build/Products/Release-maccatalyst"
BUILT_APP="$PRODUCTS_DIR/$APP_NAME.app"
STAGED_APP="$BUILD_DIR/stage/$APP_NAME.app"
ENTITLEMENTS="$SCRIPT_DIR/entitlements.plist"

if pgrep -f "$OUT_DIR/$APP_NAME.app/Contents/MacOS/" >/dev/null 2>&1; then
    echo "KeePassium Pro is running from $OUT_DIR — please quit it first (Cmd+Q), then re-run."
    exit 1
fi

echo "==> Building $APP_NAME (Mac Catalyst, Release, signing disabled)"
xcodebuild \
    -workspace "$REPO_ROOT/KeePassium.xcworkspace" \
    -scheme "$APP_NAME" \
    -configuration Release \
    -destination 'platform=macOS,variant=Mac Catalyst' \
    -derivedDataPath "$DERIVED_DATA" \
    CODE_SIGNING_ALLOWED=NO \
    CODE_SIGNING_REQUIRED=NO \
    CODE_SIGN_IDENTITY="" \
    build

echo "==> Assembling app bundle"
rm -rf "$BUILD_DIR/stage"
mkdir -p "$BUILD_DIR/stage"
ditto "$BUILT_APP" "$STAGED_APP"

# Xcode skips the "Embed Frameworks" phase when code signing is disabled,
# so embed KeePassiumLib.framework manually.
mkdir -p "$STAGED_APP/Contents/Frameworks"
rm -rf "$STAGED_APP/Contents/Frameworks/KeePassiumLib.framework"
ditto "$PRODUCTS_DIR/KeePassiumLib.framework" "$STAGED_APP/Contents/Frameworks/KeePassiumLib.framework"

echo "==> Ad-hoc signing"
codesign --force --sign - "$STAGED_APP/Contents/PlugIns/MacUtils.bundle"
codesign --force --sign - "$STAGED_APP/Contents/Frameworks/KeePassiumLib.framework"
codesign --force --sign - --entitlements "$ENTITLEMENTS" "$STAGED_APP"
codesign --verify --deep --strict "$STAGED_APP"

echo "==> Installing to $OUT_DIR/$APP_NAME.app"
mkdir -p "$OUT_DIR"
rm -rf "$OUT_DIR/$APP_NAME.app"
ditto "$STAGED_APP" "$OUT_DIR/$APP_NAME.app"

echo "Done. Launch with:"
echo "    open \"$OUT_DIR/$APP_NAME.app\""
