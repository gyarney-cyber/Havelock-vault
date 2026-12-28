# HAVELOCK Vault Commercial Packaging

This document outlines the path from the HAVELOCK Vault desktop app to paid cloud sync.

The repository uses the HAVELOCK Vault License. Household self-hosting is free. Official apps use the EULA. The copyright holder sells cloud subscriptions through Stripe Checkout and the Customer Portal. See `COMMERCIAL.md` and `api/billing.py`. Stripe Tax stays off until a registration is active.

## Subscription Strategy

Recommended starting tiers:

- Free: one device, limited vault items, local encrypted cache.
- Premium: multi-device sync, unlimited vault items, recovery-key reset, encrypted sync history.
- Family: multiple users, shared billing, future shared vaults.

Web subscriptions should use Stripe Checkout and Stripe Customer Portal. iOS and Android builds should use Apple StoreKit and Google Play Billing for digital subscription unlocks, with server-side receipt validation.

## Packaging Path

1. Launch and harden the PWA first.
2. Add installability checks: manifest, service worker, icons, offline shell, HTTPS.
3. Add Capacitor after the PWA UX is stable.
4. Build native-value features before App Store submission:
   - Biometric unlock.
   - Secure local storage for session hints, never vault plaintext.
   - Native share sheet and future autofill integration.
   - Store-compliant subscription restore flow.
5. Prepare iOS and Android projects.
6. Add screenshots, app metadata, privacy labels, and reviewer demo account.

## App Store Notes

- A thin website wrapper is risky for Apple review. The app should feel native and provide device-aware functionality.
- Google Play can support a PWA/TWA-style package, but billing and privacy rules still apply.
- Digital subscriptions sold inside app-store builds must use the platform billing flow unless a regional exemption applies.
- Always include restore purchases.

## Backend Billing Tasks

- Add subscription tables: `customer_id`, `provider`, `plan`, `status`, `current_period_end`.
- Add Stripe webhooks for subscription lifecycle events.
- Add Apple and Google receipt validation endpoints.
- Add feature gates in the API without leaking vault data.
- Keep billing metadata separate from encrypted vault blobs.

## Release Readiness

- Professional security review.
- Privacy policy and terms.
- Support email and account deletion process.
- Backup and disaster recovery plan for encrypted blobs.
- Incident response plan.
- Accessibility checks.
- Mobile viewport testing.
- Store reviewer demo account with sample encrypted data only.
