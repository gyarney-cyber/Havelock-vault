# What Havelock Vault protects against

This page is plain language. It is not an audit.

## What it is meant to protect

- Someone who steals the server database should see ciphertext, not your passwords.
- Someone who knows your email should not download the vault without a trusted device.
- A website should not get a password filled unless the origin matches and you click Fill.
- A lost export file is dangerous because it is plaintext. The app tells you to delete it.

## What it does not protect

- A stolen unlocked computer or phone.
- A master password and recovery codes that you lose.
- A person you shared a login with. They can copy it.
- Malware on the device that can read memory while the vault is open.
- A fake server if you ignore TLS warnings or fingerprint checks.
- Passkeys created by Apple or Google that never entered Havelock.

If the master password and every recovery code are gone, the vault cannot be recovered.
