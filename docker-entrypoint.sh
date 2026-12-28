#!/bin/sh
set -eu
export HAVELOCK_IN_DOCKER=1
export HAVELOCK_DATA_DIR="${HAVELOCK_DATA_DIR:-/app/api/data}"
export HAVELOCK_DATABASE="${HAVELOCK_DATABASE:-/app/api/data/havelock_sync.sqlite3}"
export HAVELOCK_TLS="${HAVELOCK_TLS:-true}"
mkdir -p "$HAVELOCK_DATA_DIR/backups" "$HAVELOCK_DATA_DIR/tls"
cd /app/api
exec python serve.py
