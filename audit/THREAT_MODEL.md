# Architecture, data flow, and threat model

```text
[User] master password, recovery codes
   -> [Desktop / phone / extension]
        device keys, vault keys in memory
        TLS + signed requests
   -> [Self-hosted server]
        ciphertext, public keys, pairing tickets
```

## Trust boundaries

- The server is untrusted for confidentiality and membership.
- TLS protects the path. It does not make the server honest.
- The web page must not ask for the master password.

## Attackers considered

- Network observer
- Stolen server disk
- Malicious or compromised server
- Lookalike website
- Removed share member

## Attackers not fully covered

- Malware on an unlocked device
- Compromised OS
- User who ignores fingerprint checks
