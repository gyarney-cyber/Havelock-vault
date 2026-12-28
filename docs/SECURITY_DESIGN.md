# Havelock Vault security design

Status: Phase 1 design. No implementation in this document.  
Date: 27 December 2026.  
This project is not audited. Nothing here is a claim that the current or planned product is secure.

Approved Phase 0 decisions this design follows:

1. Migration unwraps every existing vault, then writes one new format.
2. Unlock 2FA moves to phone approval in the Havelock Vault mobile app.
3. The macOS Accessibility typing fill is replaced. Desktop fill moves to the browser extension, with OS AutoFill later where the platform allows it.
4. Stripe remains the payment processor. This work does not add new billing or licence checks. Reading and exporting a vault, and security fixes, stay available regardless of payment.

Product rule that overrides feature breadth: when a choice trades simplicity or security for more features, choose simplicity and security.

---

## 1. Goals and non-goals

Havelock Vault is for households and very small teams who want to own their vault without being system administrators.

The server stores ciphertext and public metadata only. It never receives the master password, any decryption key, any plaintext secret, or any private key in usable form.

2FA controls access to the server. Encryption is separate. Vault keys are derived from the master password with Argon2id.

Non-goals for this work:

- Building new billing or licence gates.
- Becoming a passkey provider for credentials created by Apple, Google, or another manager unless a documented export exists.
- Push notifications as a requirement.
- A server-operated recovery back door.

---

## 2. Trust boundaries

```text
[User memory] master password, recovery codes
      |
      v
[Client: desktop / mobile / extension]
  device signing key  (OS secure storage)
  device wrapping key (OS secure storage)
  vault keys          (memory while unlocked)
      |
      | TLS, signed requests, ciphertext only
      v
[Self-hosted server]
  public keys, wrapped collection keys, encrypted items,
  encrypted audit events, pairing tickets, Stripe ids
```

The server is untrusted for confidentiality and for membership. Clients verify signatures and fingerprints. TLS protects the network path. It does not make the server honest.

A browser page served by the user’s server must never ask for the master password or decrypt vault data.

---

## 3. One cryptographic specification

All clients implement `HV-SPEC-1`. Test vectors live beside the spec. A client that cannot read another client’s output fails closed.

### 3.1 Algorithms

| Use | Choice | Rejected alternative | Why rejected |
| --- | --- | --- | --- |
| Password KDF | Argon2id, stored parameters, default `m=65536` KiB, `t=3`, `p=4` | Keep PBKDF2 for sync; use OWASP minimum 19 MiB / t=2 / p=1 | PBKDF2-310k is the current shared-vault weakness. OWASP’s minimum is for high-volume server hashing. Vault unlock is rare and local, so the current desktop parameters stay, and they already exceed the OWASP floor. Parameters are stored so they can be raised later. |
| Item and vault AEAD | AES-256-GCM, 96-bit random nonce, AAD binds vault id, item id, revision, and format version | AES-GCM with empty AAD; XChaCha20-Poly1305 | Empty AAD is the current bug. XChaCha is fine, but AES-GCM is already in `cryptography`, WebCrypto, CryptoKit, and Android Keystore-adjacent stacks. |
| Device signatures | Ed25519 | ECDSA P-256 only | Ed25519 is simpler to implement safely. P-256 remains available where a platform API requires it, wrapped behind the same interface. |
| Sharing wrap | HPKE RFC 9180, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM | Invented ECIES; RSA-OAEP | HPKE is a published standard with implementations in Python `cryptography` (≥47), Apple CryptoKit / swift-crypto, Android `android.crypto.hpke` / Tink, and JS `@hpke/core`. |
| Recovery codes | 128-bit random, Crockford base32, grouped | Current 6-word / 32-word list | Current desktop recovery is 30 bits. |
| Server session | Short-lived signed device session after approval | Email-in-URL; cookie with master-password proof | Current API trusts the email. A password equivalent must not reach the server. |

Sources checked for this table: [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) (Argon2id minimum 19 MiB, t=2, p=1; PBKDF2-HMAC-SHA256 600,000 if FIPS is required); [cryptography HPKE docs](https://cryptography.io/en/latest/hazmat/primitives/hpke/).

OPAQUE is assessed in §4.8 and is not part of HV-SPEC-1.

### 3.2 Key hierarchy

```text
master password
    -> Argon2id -> master wrapping key
        -> wraps user vault key (UVK)

recovery codes (any one unused code)
    -> Argon2id -> recovery wrapping key
        -> wraps the same UVK

UVK
    -> encrypts private vault items
    -> wraps collection keys the user owns

each device
    -> Ed25519 signing key (approval, API auth)
    -> X25519 HPKE key (receive wrapped collection keys)

each shared collection
    -> collection key (CK)
        -> wraps per-item keys (IK)
            -> encrypts one item
    -> CK wrapped with HPKE to each member device or user HPKE key
```

The master password never leaves the client. The server stores:

- password-wrapped UVK
- recovery-wrapped UVK copies
- public device keys
- HPKE-wrapped collection keys
- item ciphertext

It does not store UVK, CK, IK, or item plaintext.

### 3.3 New vault format (`hv1`)

One envelope, used by desktop, mobile, and extension:

- `format`: `hv1`
- `vaultId`, `revision`, `updatedAt`
- `kdf`: Argon2id parameters and salt
- `passwordWrappedUvk`, `recoveryWrappedUvk[]`
- `items[]`: `{ id, revision, nonce, ciphertext, deleted }`
- `collections[]` metadata that is not secret, plus encrypted names
- `devices[]` public keys and fingerprints
- `auditHead` hash

AAD for every AES-GCM seal includes `hv1`, object type, id, and revision.

Deletions are tombstones with a revision. Merge never drops a tombstone in favour of an older live copy.

### 3.4 Migration

Existing inputs:

- Desktop `vault.enc` versions 1, 2, and 3
- Shared PBKDF2 envelope used by web, extension, and desktop sync
- Possible second recovery phrase on the shared envelope

Migration steps, all on the client:

1. Write an encrypted backup of every existing file the client can see, using a backup key shown once and also wrapped by the current master password.
2. Ask for the master password. If the local file and the sync envelope need different secrets, ask for both and say so plainly.
3. Unwrap UVK / payload from each source. Decrypt. Merge items. If two copies of the same login disagree, keep both and ask the user. Never silently discard a password.
4. Generate a new UVK. Re-encrypt every item under HV-SPEC-1. Create new recovery codes. Show them once.
5. Upload the new envelope only after local write succeeds.
6. Keep the backup until the user confirms the new vault opens on desktop and, if present, on the phone.
7. Rollback restores the backup files and the previous server envelope. Rollback is tested before Apple/TOTP 2FA is removed.

If unwrap fails, stop. Do not create a fresh empty vault over the old one. That is a current `browser_session` failure mode.

---

## 4. Authentication and device approval

### 4.1 Separation

| Gate | Secret | Where it is checked |
| --- | --- | --- |
| Server access | Device signing key, after approval | Server verifies signatures. Phone approves. |
| Vault decryption | Master password or recovery code | Client only |

Phone approval does not unwrap the vault. Master password does not by itself grant a new device a server session.

Rejected: keep TOTP-inside-the-vault as unlock 2FA. Anyone with the master password can read that secret. It is not a second factor.

Rejected: keep the web platform passkey as unlock 2FA. The web vault is being retired, and that check never verified the assertion.

### 4.2 Device keys

Each desktop, phone, and extension generates:

- Ed25519 signing key pair
- X25519 HPKE key pair

Private keys live in hardware-backed or OS secure storage where the platform provides it:

- iOS / iPadOS: Secure Enclave where available, otherwise Keychain with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, user presence required for approval
- Android: StrongBox or TEE via Android Keystore, user authentication required
- macOS desktop: Keychain, Secure Enclave when present
- Windows / Linux desktop: OS credential store; document the weaker case
- Extension: non-extractable WebCrypto key in extension storage, unlocked only while the extension session is unlocked

The phone requires biometrics or the device passcode to approve a sign-in or a new device.

### 4.3 First phone

1. User installs the server and creates or migrates the vault on desktop.
2. Desktop shows a QR code: server URL, TLS SPKI pin or CA name, vault id, one-time pairing secret, desktop public key fingerprint, expiry ≤ 2 minutes.
3. Phone scans the QR, shows the desktop fingerprint, and asks the user to confirm it matches the desktop screen.
4. Phone generates device keys and sends a signed pairing request.
5. Desktop shows a matching short code. User confirms the numbers match.
6. Desktop signs approval. Server stores the phone as a trusted device.

The QR is useless after expiry or first use.

### 4.4 Later devices

A new desktop, phone, or extension:

1. Creates a pending session and a one-time challenge.
2. Shows a QR or short code.
3. A trusted device scans or the user types the short code.
4. Both screens show the same number-matching code, device name, and request type.
5. Approver signs a challenge bound to: server identity, session id, requesting device public key, action, expiry, and a random nonce.
6. Server accepts the signature once. Replay fails.

Rejected: approve from the server admin page. An admin page must never approve a device by itself.

### 4.5 No required push

A self-hosted server cannot send APNs or FCM to a published app without the publisher’s push credentials.

Default: the phone app must be open, or the user opens it, to see a pending request. Desktop and extension poll over TLS.

Optional later: a relay that carries only an opaque “open the app” ping, no vault id secrets, no codes, no keys. Not in the first build.

### 4.6 One device, no smartphone, lost phone

| Situation | Path |
| --- | --- |
| Desktop only, no phone | Recovery codes plus master password. Optional WebAuthn security key. Optional TOTP in any authenticator, enrolled only after the vault is unlocked, stored as a server-side verifier of a secret the server never sees in reusable form… see below. |
| Phone lost, desktop remains | Desktop is already trusted. Revoke the phone. Rotate device keys. Issue new recovery codes if the old ones may have been on the phone. |
| Phone lost, no other trusted device | Recovery codes. Codes are one-time. Using a code creates a new trusted device and invalidates that code. |
| All devices lost, recovery codes kept | Install a client, enter email, recovery code, and master password. Codes unlock server re-enrolment; master password still decrypts. |
| Master password and recovery codes both lost | Vault cannot be recovered. Say this at setup. |

Optional methods, not the default:

- **WebAuthn security keys.** Useful for people with no smartphone. Assess as optional second factor for server access. Do not use a platform passkey stored in the same browser profile as the only factor.
- **Standard TOTP.** Acceptable as an optional extra for users with no phone. The TOTP seed must not live only inside the vault. Enrolment stores a server-side secret verifier derived so the server can check codes without learning the master password. This is weaker than phone approval and is labelled optional.

Lockout: after repeated failures, delay grows. Lockout is per device key and per vault, not a global lock an attacker can trigger to deny the household. Rate limits survive restart. Challenges are single-use. A new approval request replaces older pending requests for the same device. The phone shows at most one approval at a time to resist approval-spam. Unexpected requests are denied by default.

### 4.7 Server authentication

Every vault, item, and pairing route requires a signed request from a trusted device, except:

- health
- first-vault creation
- recovery-code re-enrolment, which still needs the recovery code proof on the client and a new device key
- Stripe webhooks

Email in the URL is not authentication.

Rejected: keep unauthenticated `GET /vaults/{email}`. Ciphertext download without auth enables offline cracking and vault replacement.

### 4.8 PAKE / OPAQUE

OPAQUE (RFC 9807) would keep a password equivalent off the server. That is attractive.

It is not recommended for HV-SPEC-1.

Reason: the brief allows OPAQUE only if a maintained, reviewed implementation exists for every client. What exists today:

- Rust `opaque-ke`, audited by NCC Group in 2021 against an earlier draft, not against every current binding
- JS `@serenity-kit/opaque`
- Small or new Python, Swift, and Kotlin wrappers, including UniFFI experiments

There is no single maintained, reviewed OPAQUE stack that this small team can ship on Python desktop, Swift, Kotlin, and the extension with equal confidence. Device signatures already keep the master password off the server. Vault encryption stays Argon2id on the client.

Revisit OPAQUE only after a reviewed multi-platform library exists and an auditor agrees.

---

## 5. Mobile app

### 5.1 Toolkit choice

| Option | Secure storage / biometrics | Autofill and passkey provider | Reviewed crypto | Small-team maintenance |
| --- | --- | --- | --- | --- |
| Native Swift + Kotlin | Direct Keychain, Secure Enclave, Android Keystore | Required OS extensions are native | CryptoKit, CommonCrypto, Tink / Android HPKE | Two UI codebases |
| Flutter | Possible through plugins | Credential Provider and Autofill extensions still need native targets | Dart crypto plus native plugins | One UI, plus native plugins anyway |
| BeeWare / Kivy | Weak or incomplete OS integration | No credible path to iOS Credential Provider or Android Credential Manager | Would still need native crypto bindings | Poor fit |

**Choice: native Swift and Kotlin.**  
Rejected Flutter as the first implementation: autofill and passkey providers still require native extensions, so Flutter does not remove the hard part. Rejected BeeWare/Kivy: they do not meet secure storage, autofill, or passkey-provider requirements.

A later shared crypto core (for example Rust with UniFFI) is optional. It is not required to start. If added, it must use reviewed primitives and shared test vectors.

### 5.2 What the platforms require

Verified against current vendor docs:

**Apple.** A password manager integrates AutoFill with a Credential Provider Extension subclassing `ASCredentialProviderViewController`, plus the AutoFill Credential Provider entitlement on the extension and the host app. Passkeys require `ProvidesPasskeys` and the registration / assertion completion APIs. Documented on iOS 12+ for passwords and iOS 17+ / macOS 14+ for passkeys. Sources: [ASCredentialProviderViewController](https://developer.apple.com/documentation/authenticationservices/ascredentialproviderviewcontroller), [AutoFill Credential Provider entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.authentication-services.autofill-credential-provider).

**Android.** Password autofill uses `AutofillService` (API 26+). Passkeys and modern credential provider support use Credential Manager on Android 14+, with `CredentialProviderService`, `BIND_CREDENTIAL_PROVIDER_SERVICE`, and declared capabilities. Android’s provider guide states that passkey private keys must be encrypted. Sources: [Credential provider](https://developer.android.com/identity/sign-in/credential-provider), [Autofill services](https://developer.android.com/identity/autofill/autofill-services).

Phone approval and vault UI can ship before passkey-provider support. Autofill of passwords is required for the Personal mobile vault. Passkey provider support is a later step.

I could not verify every OEM AutoFill quirk. Those need physical-device tests.

### 5.3 Local protection

- Encrypted local database; keys unwrapped only after master password or biometric unlock bound to the OS keystore
- Auto-lock after idle time and when the app backgrounds
- Clipboard expiry, default 30 seconds, with a setting
- Screenshot and app-switcher protection on the vault screens
- Rooted or jailbroken phone: warn, refuse to store device keys in software-only storage if hardware storage is unavailable, and allow the user to continue only after an explicit warning. Do not pretend a compromised OS is safe.

### 5.4 Licence and stores

The project is AGPL-3.0. Apple App Store terms have a long-standing conflict with GPL/AGPL “no further restrictions” rules. Google Play has a similar structural tension even when Play does not block the upload.

**This is a release blocker for store distribution until the copyright holder decides.** Options:

1. Add an AGPL section 7 App Store / Play additional permission, and keep source available off-store.
2. Distribute mobile builds outside the stores.
3. Offer a separate commercial licence for store builds, which `COMMERCIAL.md` already contemplates.

I am not a lawyer. This needs a licence decision before store submission.

Stripe remains for web/cloud payment. Store builds that sell digital unlocks would also need StoreKit and Play Billing. That is out of scope for this design’s build work, and no new licence checks will be added here.

---

## 6. Groups and selective sharing

### 6.1 Model

Nothing is shared by default. The private vault stays private.

A user may share:

- one item, or
- a named collection

Roles: owner, editor, viewer.

A viewer who can use a secret can also copy it. The UI must say that.

### 6.2 Cryptography

- Each item has its own item key.
- The item key is wrapped by the collection key.
- The collection key is wrapped with HPKE to each member’s public key.
- Membership and permission changes are signed by an owner device key.
- Clients verify those signatures before using a new member key or a new role.
- Writes by editors are signed. Viewers cannot produce a valid write signature.

Rejected: server-only ACLs. The current org tables trust `actor_email` and cannot stop a malicious server.

### 6.3 Key authenticity

A malicious server must not be able to swap in its own public key or add a member.

- First contact with another person requires out-of-band fingerprint verification, by QR scan in person or by comparing a safety number on a trusted channel.
- Any later key change raises a blocking alert. Sharing stops until the user verifies the new fingerprint.
- The server may store public keys. Clients pin the verified fingerprint.

### 6.4 Removal and rotation

Removing a member or a device:

1. Revoke the device or membership on the server.
2. Rotate affected collection keys and item keys.
3. Re-wrap to remaining members.
4. Prompt the owner to change the underlying passwords. Rotation cannot erase what someone already saw or copied.

### 6.5 Access list and audit

One screen shows who can see what. One action removes a person or a device.

Audit history is encrypted to the vault or collection members. The server stores ciphertext events. A hash chain on the server alone is not enough, because the server can rewrite it.

---

## 7. Passkeys

Only passkeys that Havelock Vault creates, or that arrive through a documented export, can be stored or shared.

Do not assume Apple, Google, or other providers will export their passkeys. As of the sources checked for this design:

- Apple Passwords CSV export includes Title, URL, Username, Password, Notes, OTPAuth. It does not include passkeys.
- Bitwarden CSV does not include passkeys. Bitwarden JSON can include `fido2Credentials`.
- 1Password CSV does not include passkeys. 1PUX does not include passkeys. 1Password documents Credential Exchange on recent mobile OS versions.

FIDO CXF 1.0 can carry a passkey private key. CXF also says passkeys with a non-zero signature counter must be excluded from export, and importers must set counters to zero and not increment them. Havelock will import a passkey only from a format that actually contains the private key, and will report every passkey that did not transfer.

Havelock as a passkey provider:

| Platform | Path | Feasible? |
| --- | --- | --- |
| iOS 17+ | Native Credential Provider extension | Yes, native app required |
| Android 14+ | Credential Manager provider | Yes, native app required |
| macOS 14+ | Credential Provider extension; Safari may also use an extension | Possible; needs a signed native macOS target. A Python-only app cannot host `ASCredentialProviderViewController` by itself. |
| Desktop browsers | Extension WebAuthn handling | Possible later; high risk if it injects into pages. Prefer OS provider on Apple platforms. |
| Windows / Linux desktop | Browser extension | Possible later; not in the first mobile approval build |

Not feasible in this product:

- Silently taking over Apple or Google passkeys
- Filling a passkey whose private key Havelock does not hold
- Promising passkey sync with iCloud Keychain

Passkey private keys are encrypted like any other secret. Signature counters stay 0 for multi-device synced passkeys, matching CXF importer rules. Tests cover create, assert, counter behaviour, and two devices using the same stored passkey.

---

## 8. Sync

One spec, HV-SPEC-1, for desktop, mobile, and extension.

Shared test vectors prove each client can read what the others write.

Offline edits queue locally. On reconnect, merge by item id and revision. If both sides changed the same item, keep both versions and ask. Never silently discard a password.

Deletions sync as tombstones.

Rollback and tamper detection:

- Clients remember the last seen revision and audit head.
- A lower revision, a broken hash chain, or a signature failure stops sync and warns.
- The server cannot silently replace the vault with a new empty envelope.

### Feature parity

| Feature | Desktop | Mobile | Extension | Notes |
| --- | --- | --- | --- | --- |
| Unlock with master password | Yes | Yes | Yes, after device approval | Extension never loads code from the user’s server |
| Phone approval | Approves and requests | Approves | Requests | |
| Read / edit / delete items | Yes | Yes | Edit limited to save/update from a page | |
| Autofill passwords | Via extension; OS AutoFill later on macOS | OS AutoFill | Yes, origin-strict | Accessibility typing is removed |
| TOTP fill | Yes | Yes | Yes, with user action | |
| Passkey provider | Later, native helper or OS | Later | Later | Not in the first approval build |
| Sharing | Yes | Yes | View / fill shared items | Create shares on desktop or mobile first |
| Import | Yes | Optional | No | Local file only |
| Export | Yes | Yes | No | Always allowed |
| Recovery | Yes | Yes | Uses approved session | |
| Admin page | No vault secrets | No | No | |

Gaps are intentional until the later build steps.

---

## 9. Browser extension

Supported first: current Chrome, Edge, and Firefox on desktop. Safari desktop fill prefers the macOS credential provider once a native helper exists; a Safari web extension can follow.

Rules:

- Match strictly by origin: scheme, host, and port. Never fill on a mismatch.
- Never fill hidden fields.
- Never fill untrusted cross-origin frames.
- Never fill without a user action.
- Minimal permissions. No `<all_urls>` content script that auto-saves passwords.
- Secrets stay in the extension background / service worker, not in page scripts.
- Auto-lock with the same idle policy as other clients.
- Pair through the same trusted-device approval.
- The extension package is signed and installed from the browser store. It never loads code from the user’s server.

The extension shares HV-SPEC-1 and the same test vectors. UI code may differ. Crypto and merge must not.

Rejected: keep the current content script that saves passwords on submit with no confirm step, and keep suffix host matching.

Replacement for Accessibility fill: the user opens the site, the extension offers the matching login, the user chooses fill. Desktop “Open” launches the browser; it does not type keystrokes into whatever window is frontmost.

---

## 10. Setup, backup, recovery

One command installs the server:

- TLS on by default
- no default passwords
- database path on the persistent volume
- prints a QR for the first phone after the desktop vault exists

Rejected: current Compose file that publishes HTTP on port 8000 and mounts a volume the API does not use by default.

Backups:

- Automatic encrypted backups of the server ciphertext database
- Client-side encrypted export of the vault
- One-step restore, tested
- Upgrades keep the previous image and database snapshot for rollback

Recovery an ordinary person can finish:

1. Install a client.
2. Enter the server address.
3. Enter a recovery code and the master password, or pair from a remaining trusted device.
4. Confirm the vault opens.

The server operator has no back door.

Cannot be recovered:

- vault contents, if the master password and every recovery code are lost
- items a removed member already copied
- passkeys that never entered Havelock

---

## 11. Ease of use

- One screen: who can see what; remove a person or device in one action
- Import from Bitwarden CSV/JSON, 1Password CSV/1PUX, and Apple Passwords CSV
- Process files locally. Never upload plaintext.
- Warn the user to delete the export file
- Report every row that did not transfer, especially passkeys
- Prefer Bitwarden JSON over CSV when passkeys matter, and still report CXF/CXP as a later import path if both apps support it

---

## 12. Retiring the web vault

Remove, after desktop, mobile, and extension cover the same jobs:

- `web/` vault UI: create, unlock, recovery reset, item edit, 2FA screens
- Web master-password forms
- Desktop loopback handoff of the raw vault key (`local_handoff.py`, `desktopSession.ts`)
- PWA service worker that caches the vault app
- Browser routes that decrypt vault data

May remain:

- Static marketing and download pages that never ask for a master password
- Privacy and terms pages
- Stripe return pages that do not grant vault access
- A minimal server admin page: TLS status, backup, logs with no secrets. It must never unlock a vault or approve a device by itself.

Existing web users:

1. Install desktop or, later, mobile.
2. Sign in with email and master password on that client.
3. Client downloads the old envelope, migrates as in §3.4, and writes HV-SPEC-1.
4. Web vault URL then shows only “open the desktop or phone app”.

The extension stops asking for the master password on first unlock after pairing. Until pairing exists, a temporary local unlock is a migration bridge and must be removed before the web vault is retired.

Phone users of the current PWA move to the mobile app. Until that app exists, they keep using the PWA. The web vault is not removed before that move.

---

## 13. Stripe

Stripe stays the payment processor for paid plans. Existing checkout, portal, and webhook verification stay.

This design does not add billing or licence checks. It does not make export, local read, or security fixes depend on payment.

Self-hosted household servers continue to sync without a Stripe subscription.

Any later change to the current cloud `402` upload gate is a product decision, not part of this security design.

---

## 14. Implementation order

Same order as the build brief:

1. Tests around existing behaviour
2. Fixes for serious audit findings
3. Crypto and data format layer, with migration
4. Own 2FA with desktop enrolment and a minimal mobile app that pairs and approves
5. Removal of the old TOTP / platform-passkey unlock dependency, only after recovery is tested
6. Server setup, encrypted backup and restore
7. Sync and the full mobile vault
8. Browser extension
9. Removal of the web vault, only after web-only features have moved
10. Import tools
11. Groups and selective sharing
12. Passkey support

Serious findings to fix before new features: unauthenticated vault API, loopback vault-key handoff, Accessibility fill, client-side-only 2FA, PBKDF2 sync KDF, weak recovery phrase, HTTP self-host default, extension auto-save.

---

## 15. Open questions for approval

1. **Store licence.** AGPL-3.0 conflicts with App Store terms unless the copyright holder adds a section 7 permission or ships stores under a commercial licence. Which path should Phase 2 assume?
2. **macOS AutoFill.** Replacing Accessibility fill with the extension is enough for browsers. System-wide Mac AutoFill needs a signed native helper. Should that helper be in the first desktop release, or after the extension works?
3. **Users with no smartphone.** Confirm that recovery codes plus optional security key or TOTP are acceptable for server access, with phone approval as the default when a phone exists.

I could not verify: current App Store Review Guideline text line by line; every Android OEM AutoFill behaviour; whether a new app will be accepted into Apple or Google credential-exchange programs at launch.

Phase 2 starts only after this design is approved.
