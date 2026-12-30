#!/bin/bash
# Prints the certificate to sign with: scripts/identity.sh "Developer ID Application" <team>.
# The keychain may hold certificates of several teams, and an old and a new one of the same name: takes the one that ends last.
set -euo pipefail
kind=$1 team=$2 identity="" last=0
while read -r hash; do
	end=$(security find-certificate -a -Z -p -c "$kind" | awk -v h="$hash" '/^SHA-1 hash:/ { ours = $3 == h } ours && /-----BEGIN/, /-----END/' | openssl x509 -noout -enddate | cut -d= -f2)
	end=$(LC_ALL=C date -j -f "%b %e %T %Y %Z" "$end" +%s)
	if [ "$end" -gt "$last" ]; then identity=$hash last=$end; fi
done < <(security find-identity -v | sed -n "s/.*) \([0-9A-F]\{40\}\) \"$kind: .*($team)\".*/\1/p")
if [ -z "$identity" ]; then echo "No $kind certificate of team $team in the keychain" >&2; exit 1; fi
echo "$identity"
