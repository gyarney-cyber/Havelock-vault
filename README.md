# HAVELOCK Vault

Copyright (C) 2026 GYARNEY MEDIA LLC. The source is AGPL-3.0. See `LICENSE` and `COMMERCIAL.md`.

HAVELOCK Vault is an open-source password manager. Encryption happens on the device: a random vault key protects the account list with AES-256-GCM, and Argon2id wraps that key with the master password and, separately, a recovery phrase. A self-hosted server stores ciphertext only. It never receives the master password, the recovery key, or plaintext credentials.

Passkeys are part of the same model. This device can create a platform WebAuthn credential to unlock the vault, and a saved item can hold a public passkey record. The private key stays on the authenticator. Filling a passkey into another website is not implemented yet.

The public source is licensed under the GNU Affero General Public License v3.0 (`LICENSE`). That license is strict copyleft, including when the software is offered over a network. The copyright holder can still sell HAVELOCK Vault Cloud subscriptions and can offer a separate commercial license. See `COMMERCIAL.md`.

## Plans

| Plan | What you get |
| --- | --- |
| Community | Free, including self-hosted Docker | Unlimited local logins, unlock 2FA, offline vault. |
| Personal | $2/month, billed annually | Item TOTP, aliases, attachments up to 2 GB, emergency access. |
| Families | $4.50/month, billed annually, 6 people | Personal features plus shared collections. |
| Teams | $4.50 per user each month | Organizations, RBAC, audit log, CLI secrets. |
| Enterprise | $8 per user each month | Teams plus SSO, SCIM hooks, and a commercial license. |

Copyright stays with GYARNEY MEDIA LLC. AGPL-3.0 covers the source. A Stripe subscription or a commercial license does not transfer that copyright. See `COMMERCIAL.md`.

Self-host with `./up.sh` (`docker compose up --build -d`). The database file is stored in a volume. The image keeps the application code.

## Architecture

```mermaid
flowchart LR
  subgraph device [Your device]
    Desktop[HAVELOCK Vault desktop]
    Crypto[Argon2id plus AES-256-GCM]
    Desktop --> Crypto
  end
  subgraph cloud [HAVELOCK Vault Cloud]
    API[FastAPI sync API]
    DB[(SQLite in development)]
    API --> DB
  end
  Stripe[Stripe Checkout and Customer Portal]
  Desktop -->|encrypted envelope only| API
  Desktop -->|subscribe| Stripe
  Stripe -->|signed webhooks| API
```

The vault file is a version 3 envelope. Version 1 and version 2 files still open.

1. A random 256-bit vault key encrypts the account list with AES-256-GCM.
2. The master password wraps that vault key with Argon2id.
3. A recovery phrase wraps the same vault key a second time.
4. HAVELOCK Vault Cloud stores the envelope. Uploads require an active Stripe subscription. Downloads stay available after cancellation so you can take your ciphertext with you.

## Framework

| Piece | Role |
| --- | --- |
| Python 3.11+ | Application language. |
| CustomTkinter | Desktop interface. |
| Pydantic | Account and vault validation. |
| `cryptography` | AES-256-GCM for new vaults. Older files still open with Fernet and PBKDF2. |
| FastAPI | Sync API and Stripe webhooks. |
| Stripe Billing | Checkout Sessions in `subscription` mode, Customer Portal, signed webhooks. |
| SQLite | Development store for users, opaque envelopes, and entitlements. |

Password strength in `password_manager.py` follows the course rules: level 0 is letters or digits only, level 1 is letters and digits, level 2 adds a symbol. A replacement password must be at least 6 characters and must not drop to a lower level.

## Sample input and output

From `examples/sample_session.py` (sample passwords only):

```text
INPUT  master password level check
OUTPUT level=2 correct=True
OUTPUT weaker change accepted=False
OUTPUT stronger change accepted=True
INPUT  create vault and save one account
OUTPUT envelope version=2 payload_bytes=376
OUTPUT plaintext password present in file=False
OUTPUT recovery key word count=6
INPUT  unlock with master password
OUTPUT service=Example Mail username=ada@example.com
```

Cloud sync without a subscription:

```text
INPUT  PUT /vaults/ada@example.com
OUTPUT 402 HAVELOCK Vault Cloud sync requires an active Plus or Family subscription.
```

Checkout does not unlock sync by itself. A verified `checkout.session.completed` event with `payment_status` of `paid` does.

## Install the desktop app

HAVELOCK Vault runs on Mac, Linux, and Windows. From source, use the setup below on any of those systems.

The packaged app on a Mac, from this project:

```bash
bash scripts/build_macos_app.sh
```

That builds `dist/HAVELOCK Vault.app`, copies it to `/Applications` and the Desktop, and writes `dist/HAVELOCK-Vault-mac.zip` for download. Open **HAVELOCK Vault** from Applications. The first launch of an unsigned build uses Control-click → Open.

## Setup

Desktop app, from source:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Tests and the sample session:

```bash
pytest
python examples/sample_session.py
```

Style:

```bash
ruff check .
ruff format .
```

Sync API and billing, from `api/`:

```bash
cd api
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp ../.env.example ../.env
uvicorn main:app --reload
```

Fill `.env` from a [Stripe sandbox](https://docs.stripe.com/sandboxes), not from a live key and not from the shared test mode of a production account. Create a restricted secret key (`rk_...`) with only Checkout, Customers, Subscriptions, Billing Portal, and the webhook permissions this API uses. Create two Products, HAVELOCK Vault Plus and HAVELOCK Vault Family, each with its own recurring Price.

Forward webhooks while developing:

```bash
stripe listen --forward-to localhost:8000/billing/webhook \
  --events checkout.session.completed,checkout.session.async_payment_succeeded,customer.subscription.created,customer.subscription.updated,customer.subscription.deleted,invoice.paid,invoice.payment_failed,charge.dispute.created,charge.refunded,radar.early_fraud_warning.created
```

Put the signing secret in `STRIPE_WEBHOOK_SECRET`. Fulfillment happens in `POST /billing/webhook` after signature verification. The success page does not grant access.

Subscribe to these events and no others until the handler acts on them:

- `checkout.session.completed`
- `checkout.session.async_payment_succeeded`
- `customer.subscription.created`
- `customer.subscription.updated`
- `customer.subscription.deleted`
- `invoice.paid`
- `invoice.payment_failed`
- `charge.dispute.created`
- `charge.refunded`
- `radar.early_fraud_warning.created`

Billing endpoints:

- `GET /billing/plans`
- `GET /billing/{email}`
- `POST /billing/checkout` with `{"email": "ada@example.com", "plan": "plus"}`
- `POST /billing/portal` with `{"email": "ada@example.com"}`
- `POST /billing/webhook`

PWA scaffold:

```bash
cd web
npm install
npm run dev
```

## Technical decisions

- Local encryption stays on the device. Monetization gates sync uploads, not the ability to lock a vault.
- One Stripe Product per plan, so Checkout and invoices show "HAVELOCK Vault Plus" or "HAVELOCK Vault Family" instead of a shared name.
- Checkout uses dynamic payment methods. The integration does not send `payment_method_types`.
- Stripe Tax is left off. Enabling `automatic_tax` without an active registration collects nothing while looking like tax is on. See [Collect taxes for recurring payments](https://docs.stripe.com/billing/taxes/collect-taxes.md) before you charge US or EU customers.
- Webhook signatures are required. A missing or bad signature is rejected.
- Keys stay in the environment. Development refuses a live restricted key so it is not used against the local app. `HAVELOCK_ENV=production` accepts only an `rk_live_` key, a webhook secret, and public https return URLs. Full-access `sk_` keys are refused in both environments. Stripe Tax stays off until a registration is active.

## Limitations

- This is not a finished commercial password manager. It has not had an independent security audit. New vaults use Argon2id and AES-256-GCM. Older vaults still open with PBKDF2 and Fernet. There is no breach monitoring.
- Passkey support today is vault unlock with a platform authenticator, plus a public credential stored inside an encrypted item. It is not yet a relying party that creates and fills passkeys on other sites.
- The sync API trusts the email in the URL. Production needs authentication that does not reveal the master password, rate limits that survive restarts, and PostgreSQL or object storage instead of a local SQLite file.
- Family is a billing plan only. Shared vaults are not implemented.
- Dispute and early-fraud events mark the local subscription `review`. They do not automatically issue refunds or notify a human.
- The desktop app and the `web/` browser both encrypt on the device. Add and remove logins in either place. There is no separate phone app.
- Apple and Google in-app billing are not wired. Store builds that sell digital unlocks need StoreKit and Play Billing in addition to Stripe on the web.
- Losing both the master password and the recovery key makes the vault unrecoverable. That is intentional.

## Files

- `app.py`: HAVELOCK Vault desktop app.
- `crypto_service.py`, `vault_store.py`, `recovery_key.py`: encryption and the vault file.
- `password_manager.py`, `password_generator.py`, `models.py`: policy, generator, and records.
- `api/main.py`, `api/billing.py`: encrypted sync and Stripe subscriptions.
- `web/`: PWA scaffold.
- `examples/sample_session.py`: sample input and output.
- `docs/`: security model, privacy draft, and packaging notes.
- `LICENSE`: AGPL-3.0.
- `COMMERCIAL.md`: how the copyright holder sells subscriptions and commercial licenses.
- `.gitignore`, `requirements.txt`, `api/requirements.txt`, `.env.example`.
