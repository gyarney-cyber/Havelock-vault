# Audit scope

Ready for audit does not mean audited.

## Components

- Desktop app: `app.py`, `vault_store.py`, `hv1.py`
- Sync API: `api/main.py`, `api/device_auth.py`
- Device approval: `device_crypto.py`, `mobile/`
- Extension: `extension/`
- Import: `vault_import.py`
- Sharing: `share_crypto.py`
- Passkeys: `passkey_service.py`
- Server setup and backup: `server_setup.py`, `server_backup.py`

## Versions

- Source snapshot: local Phase 2/3 tree
- Published git commit on `origin/main`: `27342f74c502e4891e4794de3f668615b43b3f91` (README only)
- Python cryptography 51.0.1, argon2-cffi 25.1.0
- See `requirements.lock` and `audit/sbom-*.json`

The working tree contains the Phase 2 implementation and is not fully committed. An auditor should hash the tree they receive.

## Out of scope

- Native iOS/Android credential providers
- Independent penetration test
- Stripe production configuration
- Household field trial results
