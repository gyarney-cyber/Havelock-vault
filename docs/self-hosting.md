# Self-hosting

1. Install Docker.
2. From the repository root run `./up.sh`.
3. Trust `data/tls/ca.crt` on each client.
4. Open `https://127.0.0.1:8443/admin` for TLS and backup status. That page cannot unlock a vault.
5. Keep `data/server-secrets.json` private. It holds the backup key, admin token, and first-device setup token.
6. The first desktop reads the setup token from that file. Later devices pair from a trusted device.

The server stores ciphertext and public device keys. It does not receive the master password.
