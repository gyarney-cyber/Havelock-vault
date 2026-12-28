import { describe, expect, it } from "vitest";

import {
  createVaultEnvelope,
  decryptVaultData,
  resetMasterPassword,
  unlockWithMasterPassword
} from "./crypto";
import { VaultData } from "../types";

describe("HAVELOCK zero-knowledge crypto", () => {
  it("decrypts vault data only after local master-password unlock", async () => {
    const vault: VaultData = {
      version: 1,
      totpSecret: "",
      unlockCredentialId: "",
      accounts: [
        {
          id: "account-1",
          service: "Email",
          username: "owner@example.com",
          password: "Secret123!",
          url: "https://example.com",
          uris: [],
          notes: "",
          totpSecret: "",
          updatedAt: new Date().toISOString()
        }
      ]
    };

    const created = await createVaultEnvelope(
      "owner@example.com",
      "original-master-password",
      vault
    );
    const key = await unlockWithMasterPassword(
      created.envelope,
      "original-master-password"
    );
    const decrypted = await decryptVaultData(key, created.envelope);

    expect(decrypted.accounts[0].password).toBe("Secret123!");
    expect(JSON.stringify(created.envelope)).not.toContain("Secret123!");
  });

  it("resets the master password with the recovery key", async () => {
    const vault: VaultData = { version: 1, accounts: [], totpSecret: "", unlockCredentialId: "" };
    const created = await createVaultEnvelope(
      "owner@example.com",
      "old-master-password",
      vault
    );

    const reset = await resetMasterPassword(
      created.envelope,
      created.recoveryKey,
      "new-master-password"
    );
    const key = await unlockWithMasterPassword(
      reset.envelope,
      "new-master-password"
    );
    const decrypted = await decryptVaultData(key, reset.envelope);

    expect(decrypted).toEqual(vault);
    if (!("format" in created.envelope) || created.envelope.format !== "hv1") {
      throw new Error("New vaults must use the hv1 format.");
    }
    if (!("format" in reset.envelope) || reset.envelope.format !== "hv1") {
      throw new Error("Password reset must keep the hv1 format.");
    }
    expect(reset.envelope.passwordWrappedUvk.ciphertext).not.toEqual(
      created.envelope.passwordWrappedUvk.ciphertext
    );
  });
});
