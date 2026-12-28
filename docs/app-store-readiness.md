# HAVELOCK Vault App Store Readiness Checklist

## PWA Quality Gate

- Lighthouse PWA score reviewed.
- HTTPS production domain configured.
- Manifest has name, short name, icons, theme color, and standalone display.
- Service worker caches the app shell.
- Offline unlock works with encrypted local cache.
- Desktop and browser layouts tested at common window widths.

## iOS And Android Packaging

- Capacitor initialized after the PWA build is stable.
- Native projects generated for iOS and Android.
- App icons and splash screens generated.
- Safe-area handling tested.
- Biometric unlock added for native builds.
- Store purchase restore flow added.
- Deep links and routing tested.

## Subscriptions

- Stripe configured for web checkout.
- Apple subscription products configured.
- Google Play subscription products configured.
- Server-side receipt validation implemented.
- Restore purchases implemented.
- Subscription status synced to the API without touching vault plaintext.

## Review Materials

- Demo account with non-sensitive sample data.
- Privacy policy URL.
- Terms URL.
- Support URL or email.
- Screenshots for required device sizes.
- Clear explanation that HAVELOCK is zero-knowledge and cannot recover lost vaults without the recovery key.

## Security Release Gate

- External security review completed.
- Threat model reviewed.
- Logging policy reviewed.
- Dependency audit completed.
- Incident response plan written.
- Backup and recovery plan tested for encrypted blobs.
