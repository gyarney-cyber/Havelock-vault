"""A vault sealed in Python hv1 can be opened by the web Argon2id client."""

from __future__ import annotations

import json
import os
import subprocess

from hv1 import create_envelope
from recovery_key import generate_recovery_codes

_NODE_OPEN = r"""
import { argon2id } from "hash-wasm";

const envelope = JSON.parse(process.env.HAVELOCK_ENVELOPE);
const password = process.argv[1];
const bytes = (value) => Uint8Array.from(Buffer.from(value, "base64"));
const aad = (kind, id, revision) => new TextEncoder().encode(`hv1|${kind}|${id}|${revision}`);

const wrapped = envelope.passwordWrappedUvk;
const wrapping = await argon2id({
  password,
  salt: bytes(wrapped.salt),
  iterations: wrapped.timeCost,
  memorySize: wrapped.memoryKib,
  parallelism: wrapped.parallelism,
  hashLength: 32,
  outputType: "binary"
});
const wrappingKey = await crypto.subtle.importKey("raw", wrapping, "AES-GCM", false, ["decrypt"]);
const uvk = await crypto.subtle.decrypt(
  { name: "AES-GCM", iv: bytes(wrapped.nonce), additionalData: aad("password-wrap", envelope.vaultId, 0) },
  wrappingKey,
  bytes(wrapped.ciphertext)
);
const vaultKey = await crypto.subtle.importKey("raw", uvk, "AES-GCM", false, ["decrypt"]);
const item = envelope.items[0];
const plain = await crypto.subtle.decrypt(
  { name: "AES-GCM", iv: bytes(item.nonce), additionalData: aad("item", item.id, item.revision) },
  vaultKey,
  bytes(item.ciphertext)
);
const account = JSON.parse(new TextDecoder().decode(plain));
process.stdout.write(account.service);
"""


def test_web_client_can_open_a_python_hv1_vault(monkeypatch) -> None:
    codes = generate_recovery_codes(1)
    envelope, _uvk = create_envelope(
        {
            "accounts": [
                {
                    "id": "acct-1",
                    "service": "Mail",
                    "username": "ada@example.com",
                    "password": "stored-locally",
                }
            ]
        },
        "correct-horse-battery",
        codes,
        "ada@example.com",
    )
    monkeypatch.setenv("HAVELOCK_ENVELOPE", json.dumps(envelope))
    completed = subprocess.run(
        ["node", "--input-type=module", "-e", _NODE_OPEN, "correct-horse-battery"],
        capture_output=True,
        text=True,
        timeout=60,
        env=os.environ.copy(),
        cwd=os.path.join(os.path.dirname(__file__), "..", "web"),
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == "Mail"
