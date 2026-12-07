#!/bin/bash
# Publishes a release: builds the app, zips it and attaches it to a GitHub release.
# Bump VERSION first. Users then run install.sh to get it.
set -euo pipefail
cd "$(dirname "$0")"
VERSION=$(cat VERSION)
if [ -n "$(git status --porcelain)" ]; then echo "Commit your changes first."; exit 1; fi
if [ ! -f "$HOME/Library/Keychains/clearwave-signing.keychain-db" ]; then
  echo "No release certificate on this machine. Releases must all be signed with the same one,"
  echo "or users lose Full Disk Access on update. Run ./signing-setup.sh on the release machine only."
  exit 1
fi
./build.sh --no-install
(cd build && ditto -c -k --keepParent Clearwave.app Clearwave.zip)
git push -q
gh release create "v$VERSION" build/Clearwave.zip --title "Clearwave $VERSION" --notes "${1:-Clearwave $VERSION}"
echo "Released v$VERSION"
