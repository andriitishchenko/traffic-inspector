#!/bin/bash
# Makes build/export/Traffic Inspector.app, signed with Developer ID. Run by `make release`.
# The archive is made unsigned: signing it would need development profiles, and those need every Mac registered with the team.
# The export signs it and makes the Developer ID profiles; it reads the entitlements from a signature, so a temporary one carries them.
set -euo pipefail
cd "$(dirname "$0")/.."

archive=build/TrafficInspector.xcarchive
app="$archive/Products/Applications/Traffic Inspector.app"
project=(-project TrafficInspector.xcodeproj -configuration Release)

settings=$(xcodebuild "${project[@]}" -target TrafficInspector -showBuildSettings 2>/dev/null)
value() { awk -v k="$1" '$1 == k && $2 == "=" { print $3; exit }' <<<"$settings"; }
team=$(value DEVELOPMENT_TEAM) id=$(value TI_APP_ID) extension=$(value TI_EXT_ID) proxy=$(value TI_PROXY_ENTITLEMENT)

rm -rf "$archive" build/export
xcodebuild "${project[@]}" -scheme TrafficInspector -derivedDataPath build -archivePath "$archive" CODE_SIGNING_ALLOWED=NO -quiet archive

entitlements() {
	sed -e "s/\$(DEVELOPMENT_TEAM)/$team/" -e "s/\$(TI_APP_ID)/$id/" -e "s/\$(TI_PROXY_ENTITLEMENT)/$proxy/" "$1" > "$2"
	if grep -F '$(' "$2"; then echo "$1: a setting this script does not know" >&2; exit 1; fi
}
entitlements App/TrafficInspector.entitlements build/app.entitlements
entitlements Extension/InspectorExtension.entitlements build/extension.entitlements
codesign -f -s - -o runtime -i "$id.tool" "$app/Contents/Helpers/inspector"
codesign -f -s - -o runtime --entitlements build/extension.entitlements "$app/Contents/Library/SystemExtensions/$extension.systemextension"
codesign -f -s - -o runtime --entitlements build/app.entitlements "$app"

# A build server has no account in Xcode: it signs in with an App Store Connect API key.
auth=()
if [ -n "${ASC_KEY_PATH:-}" ]; then
	auth=(-authenticationKeyPath "$ASC_KEY_PATH" -authenticationKeyID "$ASC_KEY_ID" -authenticationKeyIssuerID "$ASC_ISSUER_ID")
fi
xcodebuild -exportArchive -archivePath "$archive" -exportOptionsPlist scripts/ExportOptions.plist -exportPath build/export -allowProvisioningUpdates ${auth[@]+"${auth[@]}"}
codesign --verify --deep --strict "build/export/Traffic Inspector.app"
