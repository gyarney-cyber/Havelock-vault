#!/bin/sh
# One-click self-hosted HAVELOCK Vault API. Copyright (C) 2026 GYARNEY MEDIA LLC.
set -eu
cd "$(dirname "$0")"

PYTHON=python3
if [ -x .venv/bin/python ]; then
  PYTHON=.venv/bin/python
fi

"$PYTHON" - <<'PY'
from server_setup import prepare_server
from server_backup import snapshot_database
from pathlib import Path

status = prepare_server()
database = Path(status["database"])
if database.exists():
    snapshot_database(database)
print("Havelock Vault server")
print(f"URL: {status['publicUrl']}")
print(f"CA certificate: {status['caCert']}")
print(f"Admin token file: {status['dataDir']}/server-secrets.json")
print("TLS is on. There is no default password.")
PY

if docker image inspect havelock-vault-api:previous >/dev/null 2>&1; then
  docker tag havelock-vault-api:latest havelock-vault-api:previous || true
fi

docker compose build
docker tag python-password-manager-api havelock-vault-api:latest 2>/dev/null || true
docker compose up -d
echo "Open https://127.0.0.1:8443/admin after trusting the local CA."
echo "Rollback: restore the latest snapshot in the vault-data volume, then start the previous image."
