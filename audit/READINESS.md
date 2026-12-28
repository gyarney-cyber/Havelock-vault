# Readiness report

Ready for audit does not mean audited.

| Item | Status | Evidence |
| --- | --- | --- |
| Audit scope | done | `audit/SCOPE.md` |
| Crypto and protocol spec with vectors | done | `audit/CRYPTO_SPEC.md`, `audit/test-vectors.json`, `tests/test_audit_vectors.py` |
| Architecture, trust boundaries, threat model | done | `audit/THREAT_MODEL.md` |
| Claims linked to code and tests | done | `audit/CLAIMS.md` |
| Known limitations and auditor questions | done | `audit/LIMITATIONS.md` |
| Build and test instructions | done | `audit/BUILD.md` |
| Pin dependencies with hashes | partly done | `requirements.lock`, `api/requirements.lock`, `requirements-server.lock`. Transitive packages are not all hashed. |
| Software bill of materials | done | `audit/sbom-python-artifacts.json`, `audit/sbom-web.json` |
| Sign releases | not done | No release signing key is configured. |
| Reproducible builds | partly done | Python lock files exist. Docker base image, PyInstaller, and npm installs can still drift. |
| CI dependency, static, and secret scans | partly done | `.github/workflows/security.yml` is written. It has not run on GitHub because most source is uncommitted. Local `pip-audit` found Pillow 13.0.0 `CVE-2026-137940`. Local Bandit reported 0 high issues, 8 medium. |
| Secret scan of git history | partly done | Committed history has no private key. README mentions the `rk_live_` prefix as documentation, not a live key. |
| Fuzz parsers, importers, protocol handlers | done | `tests/test_fuzz_parsers.py` |
| SECURITY.md | done | `SECURITY.md` |
| README, self-host, migration, recovery guides | done | `README.md`, `docs/self-hosting.md`, `docs/migration.md`, `docs/recovery.md` |
| Plain-language protection page | done | `docs/what-havelock-protects.md` |
| Household test script | done | `docs/household-test-script.md`. The 10-household trial has not been run. |
| Local test suites | done | 107 pytest tests and 20 web tests passed on 28 December 2026. |
| Desktop parity with phone app | done | `vault_cache.py` offline envelope cache, live item TOTP, 30s clipboard clear, 2 minute autolock, EULA/LICENSE in About, Shares member picker in `app.py` |
| Share key rotation after removal | done | `PUT /shares/{id}/rotate`, desktop Shares screen, `tests/test_share_crypto.py` |
| Desktop device key storage | done | macOS Keychain via `device_store.py`, `tests/test_device_store.py` |
| First-device bootstrap token | done | `api/main.py`, `tests/test_device_pairing.py` |
| Pillow CVE mitigation | partly done | Pillow 13.1.0 is not released. Product code does not call ImageMath. `tests/test_pillow_scope.py` |
| Native iPhone app | partly done | `ios/HavelockVault.xcodeproj` builds for the iOS 27 simulator with offline cache, TOTP, and an AutoFill extension. Passkey provider support is not included. |
| Monetization license | done | `LICENSE`, `EULA.md`, `COMMERCIAL.md`. Household self-host stays free. Stores and competing hosting need a commercial license. |

## Release blockers

1. Independent audit has not happened.
2. Pillow `CVE-2026-137940` remains until Pillow 13.1.0 is published. The vulnerable ImageMath path is unused.
3. The native iPhone app builds with a first AutoFill extension. Android and passkey providers are not built. AutoFill still needs a signed device test.
4. Release signing is scripted in `scripts/sign_release.sh` but no release key is configured.
5. Source is committed locally. It has not been pushed.
6. The 10-household trial has not been run.

Do not describe this project as audited or proven secure.
