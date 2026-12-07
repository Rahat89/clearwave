#!/bin/bash
# One-time setup on the machine that publishes releases.
# Creates a self-signed code signing certificate in its own keychain. Every release signed with it
# looks like the same app to macOS, so Full Disk Access survives updates.
# Keep the keychain file: if it is lost, the next release asks users for the permission once more.
set -euo pipefail
NAME="Clearwave Signing"
KC="$HOME/Library/Keychains/clearwave-signing.keychain-db"
if [ -f "$KC" ]; then echo "Already set up: $KC"; exit 0; fi
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
cat > "$TMP/cert.cnf" <<CNF
[req]
distinguished_name = dn
x509_extensions = ext
prompt = no
[dn]
CN = $NAME
[ext]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,codeSigning
CNF
/usr/bin/openssl req -x509 -newkey rsa:2048 -nodes -days 7300 -config "$TMP/cert.cnf" \
  -keyout "$TMP/key.pem" -out "$TMP/cert.pem" 2>/dev/null
/usr/bin/openssl pkcs12 -export -inkey "$TMP/key.pem" -in "$TMP/cert.pem" -name "$NAME" \
  -out "$TMP/id.p12" -passout pass:clearwave
security create-keychain -p "" "$KC"
security set-keychain-settings "$KC"
security unlock-keychain -p "" "$KC"
security import "$TMP/id.p12" -k "$KC" -P clearwave -T /usr/bin/codesign >/dev/null
security set-key-partition-list -S apple-tool:,apple: -s -k "" "$KC" >/dev/null
echo "Created $KC"
