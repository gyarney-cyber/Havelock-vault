# HAVELOCK Vault Privacy Policy Draft

This is a product-planning draft, not legal advice.

## Data HAVELOCK Should Store

- Account email for sign-in and sync ownership.
- Device registration metadata such as device name and platform.
- Subscription metadata from Stripe, Apple, or Google.
- Encrypted vault envelopes and encrypted vault revision metadata.
- Non-sensitive audit events such as sync upload/download timestamps.

## Data HAVELOCK Must Not Store

- Master passwords.
- Recovery keys.
- Raw vault keys.
- Plaintext saved passwords.
- Plaintext account service names, usernames, or notes.

## User Controls

- Export encrypted vault data.
- Delete account metadata and encrypted vault blobs.
- Clear local device cache.
- Reset master password with recovery key.
- Manage subscription through the original billing provider.

## Production Requirements

- Publish a reviewed privacy policy before launch.
- Add data deletion workflow.
- Add support contact.
- Add retention periods for audit events and deleted encrypted blobs.
- Avoid logging request bodies on vault sync endpoints.
