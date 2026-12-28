# Known limitations and open questions

- The project is not audited.
- The native iPhone app stores device keys in the Keychain. Android is not built. Secure Enclave is not used for Ed25519 or X25519 keys.
- Native OS AutoFill and passkey providers are not built.
- The phone web vault still stores device keys in browser storage.
- Share removal marks the share for rotation. The desktop Shares screen can remove a member and upload new wrapped keys.
- Desktop keys use the macOS Keychain when available, with a `0600` file fallback. The extension still stores device keys in software.
- First device bootstrap requires the setup token in `data/server-secrets.json`. Anyone who can read that file can claim an empty account.
- Self-signed TLS requires the user to trust a local CA.
- Builds are not fully reproducible: PyInstaller, Docker base image digests, and unpinned transitive npm installs can drift.
- Release signing is not configured. No release key is in this repository.
- Source is committed locally. It has not been pushed.

Open questions for an auditor:

1. Is a local setup token enough to protect first-device bootstrap on a household server?
2. Is the iPhone Keychain app acceptable before AutoFill and Android exist?
3. Is desktop-only share rotation enough until native phone apps exist?
