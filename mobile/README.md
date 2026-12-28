# Havelock Vault phone

This is the step 7 mobile vault. It pairs, unlocks with the master password, reads and edits items, syncs the hv1 envelope, resets with a recovery code, and exports ciphertext.

Serve it on the same network as the sync API:

```bash
python3 -m http.server 4173 --directory mobile
```

Trust the server CA on the phone, then open the page. Pair from the desktop QR first.

The native iPhone app lives in `ios/`. It stores device keys in the Keychain. This web page remains a fallback and stores device keys in browser storage, which is weaker than the native app. Android, AutoFill, and passkey providers are still required.

A real person must pair the phone, unlock the vault, edit a login, and confirm the desktop sees the change.
