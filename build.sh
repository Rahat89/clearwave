#!/bin/bash
# Builds Clearwave.app (universal: Apple Silicon and Intel) and installs it to /Applications.
#   ./build.sh               build and install
#   ./build.sh --no-install  build only, into build/Clearwave.app
set -euo pipefail
cd "$(dirname "$0")"
VERSION=$(cat VERSION)
APP=build/Clearwave.app
rm -rf build && mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources/web"
for arch in arm64 x86_64; do
  swiftc -O -target "$arch-apple-macos12.0" macos/main.swift -o "build/Clearwave-$arch" -framework Cocoa -framework WebKit
done
lipo -create build/Clearwave-arm64 build/Clearwave-x86_64 -output "$APP/Contents/MacOS/Clearwave"
rm build/Clearwave-arm64 build/Clearwave-x86_64
cp macos/Info.plist "$APP/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $VERSION" -c "Set :CFBundleVersion $VERSION" "$APP/Contents/Info.plist"
cp server.py "$APP/Contents/Resources/server.py"
cp web/* "$APP/Contents/Resources/web/"
cp assets/AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"
codesign --force --deep -s - "$APP" 2>/dev/null
echo "Built $APP ($VERSION)"
if [ "${1:-}" != "--no-install" ]; then
  DEST=/Applications
  [ -w "$DEST" ] || DEST="$HOME/Applications"
  mkdir -p "$DEST"
  osascript -e 'quit app "Clearwave"' >/dev/null 2>&1 || true
  rm -rf "$DEST/Clearwave.app"
  [ "$DEST" = /Applications ] && rm -rf "$HOME/Applications/Clearwave.app"
  cp -R "$APP" "$DEST/Clearwave.app"
  echo "Installed to $DEST/Clearwave.app"
fi
