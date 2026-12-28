#!/bin/bash
# Build a downloadable HAVELOCK Vault.app and install it on this Mac.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

bash "${ROOT}/scripts/sync_brand_assets.sh"

PYTHON="${ROOT}/.venv/bin/python"
if [[ ! -x "$PYTHON" ]]; then
  python3 -m venv .venv
  PYTHON="${ROOT}/.venv/bin/python"
  "$PYTHON" -m pip install -r requirements.txt
fi
"$PYTHON" -m pip install "pyinstaller>=6.11"

"$PYTHON" -m PyInstaller --noconfirm "${ROOT}/HAVELOCK Vault.spec"

APP="${ROOT}/dist/HAVELOCK Vault.app"
PLIST="${APP}/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleName HAVELOCK Vault" "$PLIST"
/usr/libexec/PlistBuddy -c "Set :CFBundleDisplayName HAVELOCK Vault" "$PLIST"
/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString 1.0.0" "$PLIST"
/usr/libexec/PlistBuddy -c "Add :CFBundleVersion string 1.0.0" "$PLIST" 2>/dev/null || \
  /usr/libexec/PlistBuddy -c "Set :CFBundleVersion 1.0.0" "$PLIST"
/usr/libexec/PlistBuddy -c "Add :NSHumanReadableCopyright string Zero-knowledge, self-hosted." "$PLIST" || \
  /usr/libexec/PlistBuddy -c "Set :NSHumanReadableCopyright Zero-knowledge, self-hosted." "$PLIST"

rm -rf "/Applications/HAVELOCK Vault.app" "${HOME}/Desktop/HAVELOCK Vault.app"
cp -R "$APP" "/Applications/HAVELOCK Vault.app"
cp -R "$APP" "${HOME}/Desktop/HAVELOCK Vault.app"

ZIP="${ROOT}/dist/HAVELOCK-Vault-mac.zip"
rm -f "$ZIP"
ditto -c -k --keepParent "$APP" "$ZIP"
echo "Installed /Applications/HAVELOCK Vault.app"
echo "Download archive: $ZIP"