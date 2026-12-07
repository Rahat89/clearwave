#!/bin/bash
# Installs or updates Clearwave from the latest release. No build tools needed.
# Run it again any time to update.
set -euo pipefail
REPO="Rahat89/clearwave"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

echo "Downloading the latest Clearwave..."
if ! curl -fsSL "https://github.com/$REPO/releases/latest/download/Clearwave.zip" -o "$TMP/Clearwave.zip"; then
  echo "Couldn't download Clearwave. Check your internet connection and try again."
  exit 1
fi

ditto -x -k "$TMP/Clearwave.zip" "$TMP"
DEST=/Applications
[ -w "$DEST" ] || DEST="$HOME/Applications"
mkdir -p "$DEST"
osascript -e 'quit app "Clearwave"' >/dev/null 2>&1 || true
# macOS ties Full Disk Access to the app's signature. Releases share one, so the permission normally
# carries over. If the installed copy was signed differently, clear its stale entry so the list is clean.
req() { codesign -d -r- "$1" 2>/dev/null | sed -n 's/^.*designated => //p'; }
if [ -d "$DEST/Clearwave.app" ] && [ "$(req "$DEST/Clearwave.app")" != "$(req "$TMP/Clearwave.app")" ]; then
  tccutil reset SystemPolicyAllFiles local.clearwave >/dev/null 2>&1 || true
  echo "This version is signed differently from the one you had: allow Full Disk Access once more."
fi
rm -rf "$DEST/Clearwave.app"
mv "$TMP/Clearwave.app" "$DEST/Clearwave.app"
# The app isn't signed with an Apple developer certificate, so clear the download flag that makes macOS block it.
xattr -dr com.apple.quarantine "$DEST/Clearwave.app" 2>/dev/null || true
VERSION=$(/usr/libexec/PlistBuddy -c "Print :CFBundleShortVersionString" "$DEST/Clearwave.app/Contents/Info.plist")
echo "Installed Clearwave $VERSION to $DEST."
open "$DEST/Clearwave.app"
