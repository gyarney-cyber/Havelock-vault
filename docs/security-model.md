# HAVELOCK Vault Security Model

HAVELOCK Vault uses a zero-knowledge model. The service is designed so the server can sync encrypted data but cannot decrypt vault contents.

## Keys

- `vaultKey`: random 256-bit key generated on the user's device.
- `masterWrappingKey`: derived locally from the master password.
- `recoveryWrappingKey`: derived locally from the recovery key phrase.

The `vaultKey` encrypts vault data. The master password and recovery key do not encrypt vault entries directly; they wrap the `vaultKey`.

## Master Password Reset

Reset is possible only when the user has the recovery key:

1. The client downloads or loads the encrypted vault envelope.
2. The user enters the recovery key phrase.
3. The client unwraps the `vaultKey` locally.
4. The user enters a new master password.
5. The client creates a new password-wrapped copy of the same `vaultKey`.
6. The encrypted vault payload remains unchanged.
7. The client syncs the updated envelope.

The server never receives the recovery key, master password, raw vault key, or decrypted vault entries.

## Unrecoverable Case

If the user loses both the master password and recovery key, HAVELOCK cannot recover the vault contents. This is intentional and should be clearly shown during onboarding.

## Production Review Items

- Replace the MVP PBKDF2 derivation with reviewed Argon2id settings.
- Add browser extension and autofill threat modeling before implementing autofill.
- Add independent security review before charging customers.
- Add monitoring that avoids logging sensitive request bodies.
