# HAVELOCK Vault Sync API

FastAPI scaffold for syncing encrypted HAVELOCK Vault envelopes.

## Run

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --reload
```

## Endpoints

- `GET /health`: service health.
- `POST /users`: create or return a sync user.
- `POST /users/{email}/devices`: register a device for audit and future authorization.
- `GET /vaults/{email}`: download the encrypted vault envelope.
- `PUT /vaults/{email}`: upload an encrypted vault envelope. Requires an active HAVELOCK Vault Plus or Family subscription.
- `GET /billing/plans`, `GET /billing/{email}`, `POST /billing/checkout`, `POST /billing/portal`, `POST /billing/webhook`: Stripe subscription entitlement. See the repository README.

## Zero-Knowledge Rules

The API stores only:

- Encrypted vault payload ciphertext.
- Wrapped vault key ciphertext.
- User/device metadata.
- Non-sensitive audit events.

The API must never accept or log:

- Master passwords.
- Recovery keys.
- Raw vault keys.
- Plaintext account passwords.
- Plaintext account service names or usernames.

The SQLite database is for local development. Production should move to PostgreSQL plus object storage for larger encrypted vault blobs.
