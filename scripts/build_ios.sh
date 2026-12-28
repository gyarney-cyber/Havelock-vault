#!/bin/bash
# Build the native iOS app for the simulator.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
bash "${ROOT}/scripts/sync_brand_assets.sh"
cd "$ROOT/ios"
python3 generate_xcodeproj.py
xcodebuild \
  -project HavelockVault.xcodeproj \
  -scheme HavelockVault \
  -destination 'platform=iOS Simulator,name=iPhone 18 Pro,OS=latest' \
  -derivedDataPath "$ROOT/ios/DerivedData" \
  build
