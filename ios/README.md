# Havelock Vault for iPhone

Native Swift app. Device keys stay in the Keychain with `WhenUnlockedThisDeviceOnly`.

```bash
python3 ios/generate_xcodeproj.py
open ios/HavelockVault.xcodeproj
```

Or build for the simulator:

```bash
./scripts/build_ios.sh
```

Pair by scanning the desktop QR. Paste the local CA certificate if the phone does not already trust `data/tls/ca.crt`. Unlock with the master password and Face ID or the device passcode. The encrypted vault is cached on the phone for offline unlock. Item authenticator codes can be copied. Copied secrets expire from the clipboard after 30 seconds. The AutoFill extension can fill a saved login after the master password is entered. Passkey provider support is a later step. Enable Havelock Vault in iOS AutoFill settings after installing a signed build.
