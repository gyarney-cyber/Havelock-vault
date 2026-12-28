#!/bin/sh
# Sign a release tarball. Requires HAVELOCK_RELEASE_KEY to point at a private key.
set -eu
if [ -z "${HAVELOCK_RELEASE_KEY:-}" ]; then
  echo "HAVELOCK_RELEASE_KEY is not set. Release signing is not configured."
  exit 1
fi
ARCHIVE="${1:-}"
if [ -z "$ARCHIVE" ] || [ ! -f "$ARCHIVE" ]; then
  echo "Usage: HAVELOCK_RELEASE_KEY=/path/to/key scripts/sign_release.sh archive.tar.gz"
  exit 1
fi
openssl dgst -sha256 -sign "$HAVELOCK_RELEASE_KEY" -out "$ARCHIVE.sig" "$ARCHIVE"
echo "Wrote $ARCHIVE.sig"
