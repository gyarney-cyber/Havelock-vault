import { describe, expect, it } from "vitest";

import { createVaultEnvelope, unlockWithMasterPassword } from "./crypto";
import { emptyVault } from "../types";

describe("shared vault hostile cases", () => {
  it("rejects a tampered payload ciphertext", async () => {
    const created = await createVaultEnvelope("ada@example.com", "master-password-12", {
      ...emptyVault(),
      accounts: [
        {
          id: "account-1",
          service: "Mail",
          username: "ada@example.com",
          password: "stored-locally",
          url: "",
          uris: [],
          notes: "",
          totpSecret: "",
          updatedAt: "2026-12-20T00:00:00.000Z"
        }
      ]
    });
    if (!("format" in created.envelope) || created.envelope.format !== "hv1") {
      throw new Error("New vaults must use the hv1 format.");
    }
    const tampered = {
      ...created.envelope,
      items: created.envelope.items.map((item, index) =>
        index === 0 ? { ...item, ciphertext: `${item.ciphertext.slice(0, -2)}aa` } : item
      )
    };
    await expect(unlockWithMasterPassword(tampered, "master-password-12")).rejects.toThrow();
  });

  it("rejects the wrong master password", async () => {
    const created = await createVaultEnvelope("ada@example.com", "master-password-12", emptyVault());
    await expect(unlockWithMasterPassword(created.envelope, "wrong-password-12")).rejects.toThrow();
  });
});
