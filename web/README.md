# HAVELOCK Vault PWA

Mobile-first PWA scaffold for HAVELOCK Vault.

## Run

```bash
npm install
npm run dev
```

Set the sync API URL when needed:

```bash
VITE_HAVELOCK_API_URL=http://localhost:8000 npm run dev
```

## Security Model

- The PWA creates a random vault key on the device.
- The master password wraps the vault key locally.
- The recovery key wraps the same vault key locally.
- Vault entries are encrypted before they are cached or synced.
- The sync API receives encrypted vault envelopes only.

For a production release, replace the PBKDF2 MVP derivation with a reviewed Argon2id implementation and complete an external security review.
