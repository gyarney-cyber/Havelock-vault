"""Developer CLI for HAVELOCK Vault.

`export-env` decrypts a local vault on this machine and prints env lines.
`cloud-secrets` downloads ciphertext only. It does not decrypt.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.request

from crypto_service import CryptoService, VaultCryptoError


def export_env(vault_path: str, master_password: str) -> int:
    """Print SERVICE=password lines from the local encrypted vault."""
    try:
        with open(vault_path, "rb") as handle:
            blob = handle.read()
        if blob.lstrip().startswith(b"{") and b'"format": "hv1"' in blob:
            from hv1 import open_with_password

            payload = open_with_password(
                json.loads(blob.decode("utf-8")), master_password
            )[0]
        else:
            plaintext = CryptoService().decrypt(blob, master_password)
            payload = json.loads(plaintext.decode("utf-8"))
    except (OSError, VaultCryptoError, json.JSONDecodeError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    for account in payload.get("accounts", []):
        key = "".join(
            character
            for character in account.get("service", "secret").upper()
            if character.isalnum() or character == "_"
        )
        print(f"{key}={account.get('password', '')}")
    return 0


def cloud_secrets(api_url: str, token: str) -> int:
    """Print ciphertext items from the Teams or Enterprise API."""
    request = urllib.request.Request(
        f"{api_url.rstrip('/')}/cli/secrets",
        headers={"Authorization": f"Bearer {token}"},
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        payload = json.loads(response.read().decode("utf-8"))
    json.dump(payload, sys.stdout)
    print()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="HAVELOCK Vault developer CLI")
    sub = parser.add_subparsers(dest="command", required=True)
    local = sub.add_parser(
        "export-env", help="Decrypt a local vault and print env lines"
    )
    local.add_argument("--vault", required=True)
    remote = sub.add_parser(
        "cloud-secrets", help="Download encrypted items with an API token"
    )
    remote.add_argument(
        "--api", default=os.environ.get("HAVELOCK_API_URL", "http://127.0.0.1:8000")
    )
    remote.add_argument("--token", default=os.environ.get("HAVELOCK_TOKEN", ""))
    args = parser.parse_args()
    if args.command == "export-env":
        master = os.environ.get("HAVELOCK_MASTER_PASSWORD", "")
        if not master:
            print("Set HAVELOCK_MASTER_PASSWORD in the environment.", file=sys.stderr)
            return 1
        return export_env(args.vault, master)
    if not args.token:
        print("Pass --token or set HAVELOCK_TOKEN.", file=sys.stderr)
        return 1
    return cloud_secrets(args.api, args.token)


if __name__ == "__main__":
    raise SystemExit(main())
