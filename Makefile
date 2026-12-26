# Settings of a release build: see .env.example.
-include .env
export ASC_KEY_PATH ASC_KEY_ID ASC_ISSUER_ID

SCHEME := TrafficInspector
CONFIG := Debug
APP     = build/Build/Products/$(CONFIG)/Traffic Inspector.app
XCODE   = xcodebuild -project TrafficInspector.xcodeproj -scheme $(SCHEME) -configuration $(CONFIG) -derivedDataPath build
RELEASE = build/export/Traffic Inspector.app
# The notarytool profile in the keychain.
NOTARY := traffic-inspector
# With an App Store Connect API key, that key instead.
NOTARY_AUTH = $(if $(ASC_KEY_PATH),--key "$(ASC_KEY_PATH)" --key-id "$(ASC_KEY_ID)" --issuer "$(ASC_ISSUER_ID)",--keychain-profile $(NOTARY))

.PHONY: gen icon build build-unsigned release notarize pkg test install run cli logs clean

## The Xcode project is made from project.yml.
gen:
	xcodegen generate

## The app icon is drawn in docs/icon.svg; run after changing it. Needs rsvg-convert (brew install librsvg).
icon:
	for s in 16 32 64 128 256 512 1024; do \
		rsvg-convert -w $$s -h $$s docs/icon.svg -o App/Assets.xcassets/AppIcon.appiconset/icon_$$s.png || exit 1; done

## Signed debug build with the system extension. Its development profiles need this Mac registered with the developer team.
build: gen
	$(XCODE) -allowProvisioningUpdates build

## Everything but the system extension works in this build: system proxy, devices, simulators, WireGuard.
build-unsigned: gen
	$(XCODE) CODE_SIGNING_ALLOWED=NO build

## The whole suite, in parallel. One test: swift test --filter testName
test:
	swift test --parallel

## Signed with Developer ID: needs that certificate with its key, and an account of the team in Xcode → Settings → Accounts.
release: gen
	scripts/release.sh

## Apple's check of the release build: macOS takes a system extension with Developer ID only after it.
## Once before: xcrun notarytool store-credentials $(NOTARY) --team-id J4NANQ9H36
notarize: release
	ditto -c -k --keepParent "$(RELEASE)" build/notarize.zip
	xcrun notarytool submit build/notarize.zip $(NOTARY_AUTH) --wait
	xcrun stapler staple "$(RELEASE)"

## The installer to give to others, build/TrafficInspector-<version>.pkg: signed with Developer ID Installer and notarized, like the app in it.
pkg: notarize
	scripts/package.sh
	set -e; for p in build/TrafficInspector-*.pkg; do \
		xcrun notarytool submit "$$p" $(NOTARY_AUTH) --wait; xcrun stapler staple "$$p"; done

## Notarized release build in /Applications: macOS installs system extensions only for apps there.
install: notarize
	# In place: macOS may remove the extension with its app. Files of an older build must go, or the signature is broken.
	rsync -a --delete "$(RELEASE)/" "/Applications/Traffic Inspector.app/"
	codesign --verify --deep --strict "/Applications/Traffic Inspector.app"

run: build-unsigned
	open "$(APP)"

## The engine alone, in the terminal.
cli:
	swift run inspector run --all

logs:
	log stream --level debug --predicate 'subsystem == "at.traffic-inspector"'

clean:
	rm -rf build .build TrafficInspector.xcodeproj
