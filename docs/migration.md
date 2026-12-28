# Migration

Old vault files open with the master password, then rewrite as `hv1`.

1. Unlock the desktop app.
2. Save the new recovery codes.
3. Confirm the same logins open after lock and unlock.
4. Keep `vault.enc.pre-hv1` until you are sure. Rollback restores that backup.

If migration fails, the original file is left in place.
