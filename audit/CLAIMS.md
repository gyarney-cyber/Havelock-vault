# Security claims, code, and tests

| Claim | Code | Test |
| --- | --- | --- |
| Vault file hides plaintext | `hv1.py` | `tests/test_hv1.py` |
| Published vector opens | `audit/test-vectors.json` | `tests/test_audit_vectors.py` |
| Unsigned vault download fails | `api/main.py` | `tests/test_api_current.py` |
| Replayed device request fails | `api/device_auth.py` | `tests/test_device_pairing.py` |
| First device bootstrap needs the setup token | `api/main.py` | `tests/test_device_pairing.py` |
| Recovery opens hv1 | `hv1.py`, `vault_store.py` | `tests/test_unlock_recovery.py` |
| Backup restore works | `server_backup.py` | `tests/test_server_backup.py` |
| Tombstones stop undelete | `vault_merge.py` | `tests/test_vault_merge.py` |
| Origin mismatch is not filled | `web/src/lib/originMatch.ts` | `web/src/lib/originMatch.test.ts` |
| Import stays local and reports skips | `vault_import.py` | `tests/test_vault_import.py` |
| Swapped share key is rejected | `api/main.py` | `tests/test_share_crypto.py` |
| Member removal requires key rotation | `api/main.py`, `vault_sync.py` | `tests/test_share_crypto.py` |
| Desktop device keys stay off a world-readable file | `device_store.py` | `tests/test_device_store.py` |
| ImageMath CVE sink is unused | product Python | `tests/test_pillow_scope.py` |
| Passkey counter stays 0 | `passkey_service.py` | `tests/test_passkeys.py` |
| Parsers survive random input | parsers/importers | `tests/test_fuzz_parsers.py` |
