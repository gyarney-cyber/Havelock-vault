"""Sample HAVELOCK Vault session.

Prints inputs and outputs for a local vault. Passwords in the printed vault
are the sample values below. Do not use them for a real account.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from models import AccountEntry
from password_manager import PasswordManager
from vault_store import VaultStore


def main() -> None:
    master_password = "Harbor-Night-42!"
    policy = PasswordManager(master_password)
    print("INPUT  master password level check")
    print(f"OUTPUT level={policy.get_level()} correct={policy.is_correct(master_password)}")
    print(f"OUTPUT weaker change accepted={policy.set_password('abc123')}")
    print(f"OUTPUT stronger change accepted={policy.set_password('Locker-88#pine')}")

    with tempfile.TemporaryDirectory() as directory:
        store = VaultStore(Path(directory) / "vault.enc")
        _data, recovery_key = store.create(master_password)
        store.add_or_update(
            AccountEntry(
                service="Example Mail",
                username="ada@example.com",
                password="Locker-88#pine",
                notes="Sample only",
            )
        )
        locked = store.vault_path.read_text(encoding="utf-8")
        envelope = json.loads(locked)
        print("INPUT  create vault and save one account")
        print(
            "OUTPUT envelope version="
            f"{envelope['version']} payload_bytes={len(envelope['vault_payload'])}"
        )
        print("OUTPUT plaintext password present in file=" + str("Locker-88#pine" in locked))
        print("OUTPUT recovery key word count=" + str(len(recovery_key.split("-"))))

        fresh = VaultStore(store.vault_path)
        opened = fresh.unlock(master_password)
        account = opened.sorted_accounts()[0]
        print("INPUT  unlock with master password")
        print(f"OUTPUT service={account.service} username={account.username}")


if __name__ == "__main__":
    main()
