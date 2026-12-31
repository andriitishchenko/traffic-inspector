#!/bin/bash
# Puts the secrets of the release workflow into the environment "release" of a GitHub repository, through gh:
# scripts/release-secrets.sh <owner/repository>
# The folder holds application.key and application.cer, installer.key and installer.cer (Developer ID), and AuthKey_<Key ID>.p8.
# The .p12 file and its password are made here and kept nowhere else.
# The folder and the Issuer ID come from .env (see .env.example), or: scripts/release-secrets.sh <owner/repository> <folder> <Issuer ID>
set -euo pipefail
umask 077
fail() { echo "$1" >&2; exit 1; }
cd "$(dirname "$0")/.."
if [ -f .env ]; then . ./.env; fi
repo=${1:-} folder=${2:-${RELEASE_KEYS:-}} issuer=${3:-${ASC_ISSUER_ID:-}}
[[ $repo == */* ]] || fail "Which repository? $0 <owner/repository>"
[ -n "$folder" ] && [ -n "$issuer" ] || fail "Fill in .env, or: $0 <owner/repository> <folder> <Issuer ID>"
[[ $issuer =~ ^[0-9a-fA-F-]{36}$ ]] || fail "$issuer is not an Issuer ID: it is above the list of keys in App Store Connect"
team=$(sed -n 's/^ *DEVELOPMENT_TEAM: *//p' project.yml)
p8=("$folder"/AuthKey_*.p8)
[ ${#p8[@]} = 1 ] && [ -f "${p8[0]}" ] || fail "Needed: one AuthKey_<Key ID>.p8 in $folder"
key=$(basename "${p8[0]}" .p8) key=${key#AuthKey_}
gh api "repos/$repo/environments/release" --silent || fail "No environment release in $repo"

work=$(mktemp -d) keychain=$work/secrets.keychain-db
trap 'security delete-keychain "$keychain" 2>/dev/null; rm -rf "$work"' EXIT
password=$(openssl rand -hex 24)
security create-keychain -p "$password" "$keychain"
security unlock-keychain -p "$password" "$keychain"

for kind in Application Installer; do
	file=$folder/$(tr '[:upper:]' '[:lower:]' <<<"$kind")
	[ -f "$file.key" ] && [ -f "$file.cer" ] || fail "Needed: $file.key and $file.cer"
	/usr/bin/openssl x509 -inform DER -in "$file.cer" -out "$work/$kind.pem" 2>/dev/null || fail "$file.cer is not a certificate"
	name=$(/usr/bin/openssl x509 -noout -subject -nameopt multiline -in "$work/$kind.pem" | sed -n 's/^ *commonName *= //p')
	[[ $name == "Developer ID $kind: "*"($team)" ]] || fail "$file.cer is another certificate: $name"
	/usr/bin/openssl x509 -noout -checkend $((90 * 86400)) -in "$work/$kind.pem" >/dev/null || fail "$file.cer ends in less than 90 days"
	[ "$(/usr/bin/openssl x509 -noout -pubkey -in "$work/$kind.pem")" = "$(/usr/bin/openssl pkey -pubout -in "$file.key")" ] || fail "$file.key does not belong to $file.cer"
	echo "$name: until $(/usr/bin/openssl x509 -noout -enddate -in "$work/$kind.pem" | cut -d= -f2)"
	P12_PASSWORD=$password /usr/bin/openssl pkcs12 -export -inkey "$file.key" -in "$work/$kind.pem" -name "$name" -out "$work/$kind.p12" -passout env:P12_PASSWORD
	security import "$work/$kind.p12" -k "$keychain" -P "$password" -A >/dev/null
done
security set-key-partition-list -S apple-tool:,apple: -s -k "$password" "$keychain" >/dev/null
security export -k "$keychain" -t identities -f pkcs12 -P "$password" -o "$work/both.p12" >/dev/null 2>&1 || fail "Cannot make the .p12 file"

secret() { gh secret set "$1" --repo "$repo" --env release; }
base64 -i "$work/both.p12" | secret CERTIFICATES_P12
printf '%s' "$password" | secret CERTIFICATES_PASSWORD
secret ASC_KEY_P8 <"${p8[0]}"
printf '%s' "$key" | secret ASC_KEY_ID
printf '%s' "$issuer" | secret ASC_ISSUER_ID
gh secret list --repo "$repo" --env release
echo "Done. Keep $folder in a safe place, outside of any repository."
