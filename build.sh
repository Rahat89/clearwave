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
  if ! swiftc -O -target "$arch-apple-macos12.0" macos/main.swift -o "build/Clearwave-$arch" -framework Cocoa -framework WebKit; then
    rm -rf build
    echo
    echo "The Swift compiler failed, so nothing was built or installed."
    echo "You don't need to build Clearwave to use it: run ./install.sh to get the ready-made app."
    echo "If the errors mention 'redefinition of module SwiftBridging', your Command Line Tools are broken;"
    echo "reinstall them: sudo rm -rf /Library/Developer/CommandLineTools && xcode-select --install"
    exit 1
  fi
done
lipo -create build/Clearwave-arm64 build/Clearwave-x86_64 -output "$APP/Contents/MacOS/Clearwave"
rm build/Clearwave-arm64 build/Clearwave-x86_64
cp macos/Info.plist "$APP/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $VERSION" -c "Set :CFBundleVersion $VERSION" "$APP/Contents/Info.plist"
cp server.py "$APP/Contents/Resources/server.py"
cp web/* "$APP/Contents/Resources/web/"
cp assets/AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"
# Sign with the release certificate when this machine has one (see signing-setup.sh), so macOS sees
# every version as the same app and keeps its Full Disk Access. Otherwise sign ad hoc.
KC="$HOME/Library/Keychains/clearwave-signing.keychain-db"
if [ -f "$KC" ]; then
  LIST=()
  while IFS= read -r line; do LIST+=("$line"); done < <(security list-keychains -d user | sed 's/^ *"//;s/"$//')
  security unlock-keychain -p "" "$KC"
  security list-keychains -d user -s "${LIST[@]}" "$KC"
  trap 'security list-keychains -d user -s "${LIST[@]}"' EXIT
  codesign --force --deep -s "Clearwave Signing" "$APP" 2>/dev/null
  security list-keychains -d user -s "${LIST[@]}"; trap - EXIT
  SIGNED="release certificate"
else
  codesign --force --deep -s - "$APP" 2>/dev/null
  SIGNED="ad hoc"
fi
echo "Built $APP ($VERSION, signed: $SIGNED)"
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
