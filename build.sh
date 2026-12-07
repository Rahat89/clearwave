#!/bin/bash
# Builds Clearwave.app and installs it to ~/Applications.
set -euo pipefail
cd "$(dirname "$0")"
APP=build/Clearwave.app
rm -rf build && mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources/web"
swiftc -O macos/main.swift -o "$APP/Contents/MacOS/Clearwave" -framework Cocoa -framework WebKit
cp macos/Info.plist "$APP/Contents/Info.plist"
cp server.py "$APP/Contents/Resources/server.py"
cp web/* "$APP/Contents/Resources/web/"
cp assets/AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"
codesign --force --deep -s - "$APP" 2>/dev/null
if [ "${1:-}" != "--no-install" ]; then
  mkdir -p "$HOME/Applications"
  rm -rf "$HOME/Applications/Clearwave.app"
  cp -R "$APP" "$HOME/Applications/Clearwave.app"
  echo "Installed to ~/Applications/Clearwave.app"
fi
