# Havelock Vault phone

This is the step 7 mobile vault. It pairs, unlocks with the master password, reads and edits items, syncs the hv1 envelope, resets with a recovery code, and exports ciphertext.

Serve it on the same network as the sync API:

```bash
python3 -m http.server 4173 --directory mobile
```

Trust the server CA on the phone, then open the page. Pair from the desktop QR first.

Native iOS and Android apps with Keychain, Secure Enclave, and OS AutoFill are still required. Xcode is not installed on this machine, so those apps cannot be built here. This page stores device keys in browser storage, which is weaker than a native app.

A real person must pair the phone, unlock the vault, edit a login, and confirm the desktop sees the change.
