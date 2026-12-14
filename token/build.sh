#!/bin/bash
# Builds the token host app and its CryptoTokenKit extension from source, then signs them ad hoc.
# Needs only the Swift compiler (Xcode or the Command Line Tools). Usage: build.sh <output-dir>
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:?usage: build.sh <output-dir>}"
APP="$OUT/KMSCodesign.app"
EXT="$APP/Contents/PlugIns/KMSCodesignToken.appex"

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$EXT/Contents/MacOS"
cp "$SRC/Host/Info.plist" "$APP/Contents/Info.plist"
cp "$SRC/Extension/Info.plist" "$EXT/Contents/Info.plist"

swiftc -O -module-name KMSCodesignToken -application-extension -parse-as-library \
  "$SRC/Extension/Token.swift" -o "$EXT/Contents/MacOS/KMSCodesignToken" \
  -Xlinker -e -Xlinker _NSExtensionMain -framework CryptoTokenKit

swiftc -O "$SRC/Host/main.swift" -o "$APP/Contents/MacOS/kms-codesign-host" -framework CryptoTokenKit

# Ad hoc signatures: enough for macOS to load the extension on the machine that built it.
codesign --force --sign - --entitlements "$SRC/Extension/Token.entitlements" "$EXT"
codesign --force --sign - "$APP"

echo "$APP"
