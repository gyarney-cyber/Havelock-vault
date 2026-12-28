# Cryptography and protocol specification

This matches the current code. It is not a proof of security.

## Vault format `hv1`

- KDF: Argon2id, memory 65536 KiB, time 3, parallelism 4, salt 16 bytes, key 32 bytes
- Wrap and item seal: AES-256-GCM, 96-bit random nonce
- AAD: `hv1|{kind}|{id}|{revision}`
- User vault key wrapped by master password and by 128-bit Crockford recovery codes
- Test vectors: `audit/test-vectors.json`

## Device approval

- Ed25519 request signatures over method, path, timestamp, nonce, and body hash
- First device bootstrap requires the server setup token
- Pairing tickets expire after 120 seconds and are single-use
- Approval signatures bind server, session, requesting device, action, expiry, nonce, and match code

## Sharing

- Collection key wrapped with HPKE: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM
- Item key wrapped by the collection key with AES-256-GCM
- Membership and writes signed with Ed25519

## Passkeys

- Havelock-created passkeys use P-256
- Private keys stay in the encrypted item
- Synced signature counter stays 0
