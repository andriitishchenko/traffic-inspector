#!/bin/bash
# Makes build/TrafficInspector-<version>.pkg from the app in build/export, signed with Developer ID Installer. Run by `make pkg`.
set -euo pipefail
cd "$(dirname "$0")/.."

app="build/export/Traffic Inspector.app"
info="$PWD/$app/Contents/Info.plist"
version=$(plutil -extract CFBundleShortVersionString raw "$info")
id=$(plutil -extract CFBundleIdentifier raw "$info")
system=$(plutil -extract LSMinimumSystemVersion raw "$info")
team=$(codesign -dvv "$app" 2>&1 | sed -n 's/^TeamIdentifier=//p')

# The keychain may hold certificates of several teams: only the one of the app's team will do.
identity=$(security find-identity -v | sed -n "s/.*\"\(Developer ID Installer: .*($team)\)\".*/\1/p" | head -1)
if [ -z "$identity" ]; then echo "No Developer ID Installer certificate of team $team in the keychain" >&2; exit 1; fi

work=build/pkg out="build/TrafficInspector-$version.pkg"
rm -rf "$work" build/TrafficInspector-*.pkg
mkdir -p "$work/root/Applications"
ditto "$app" "$work/root/Applications/Traffic Inspector.app"

# Not relocatable: otherwise the installer updates any other copy of the app it finds, and leaves /Applications empty.
pkgbuild --analyze --root "$work/root" "$work/components.plist"
plutil -replace 0.BundleIsRelocatable -bool NO "$work/components.plist"
pkgbuild --root "$work/root" --component-plist "$work/components.plist" --identifier "$id.pkg" --version "$version" --install-location / "$work/app.pkg"

# Without the architectures the installer asks for Rosetta on Apple silicon.
plutil -create xml1 "$work/product.plist"
plutil -insert os -json "[\"$system\"]" "$work/product.plist"
plutil -insert arch -json '["arm64", "x86_64"]' "$work/product.plist"
productbuild --product "$work/product.plist" --package "$work/app.pkg" --identifier "$id.installer" --version "$version" --sign "$identity" --timestamp "$out"
pkgutil --check-signature "$out"
