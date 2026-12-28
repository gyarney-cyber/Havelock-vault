#!/bin/bash
# Copy icons from "Havelock Vault logos and UI-project" into app targets.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ICONS="${ROOT}/Havelock Vault logos and UI-project/havelock-vault-icons"

if [[ ! -d "$ICONS" ]]; then
  echo "Brand kit missing: $ICONS" >&2
  exit 1
fi

mkdir -p "${ROOT}/assets" "${ROOT}/web/public/icons" "${ROOT}/extension/public"

cp "${ICONS}/macos/HavelockVault.icns" "${ROOT}/assets/havelock-vault.icns"
cp "${ICONS}/ios/AppIcon-1024.png" "${ROOT}/assets/havelock-vault.png"
cp "${ICONS}/ios/AppIcon-1024.png" \
  "${ROOT}/ios/HavelockVault/Assets.xcassets/AppIcon.appiconset/AppIcon-1024.png"

for size in 16 32 48 128; do
  cp "${ICONS}/extension/icon-${size}.png" "${ROOT}/extension/public/icon-${size}.png"
done
cp "${ICONS}/extension/icon-48.png" "${ROOT}/extension/public/havelock-mark.png"

cp "${ICONS}/linux/havelock-vault-512.png" "${ROOT}/web/public/icons/icon-512.png"
cp "${ICONS}/linux/havelock-vault-256.png" "${ROOT}/web/public/icons/icon-192.png"
cp "${ICONS}/windows/HavelockVault.ico" "${ROOT}/assets/havelock-vault.ico"

mkdir -p "${ROOT}/assets/linux"
for size in 16 32 48 64 128 256 512; do
  cp "${ICONS}/linux/havelock-vault-${size}.png" "${ROOT}/assets/linux/havelock-vault-${size}.png"
done

echo "Synced brand icons from UI project into assets, iOS, web, and extension."