import { z } from "zod";

export const accountEntrySchema = z.object({
  id: z.string(),
  service: z.string().min(1),
  username: z.string().min(1),
  password: z.string().min(1),
  url: z.string().default(""),
  uris: z.array(z.string()).default([]),
  notes: z.string().default(""),
  totpSecret: z.string().default(""),
  updatedAt: z.string()
});

export const vaultSchema = z.object({
  version: z.literal(1),
  accounts: z.array(accountEntrySchema),
  totpSecret: z.string().default(""),
  unlockCredentialId: z.string().default("")
});

export type AccountEntry = z.infer<typeof accountEntrySchema>;
export type VaultData = z.infer<typeof vaultSchema>;

export type WrappedVaultKey = {
  salt: string;
  iv: string;
  ciphertext: string;
  iterations: number;
  kdf: "PBKDF2-SHA-256";
};

export type LegacyVaultEnvelope = {
  version: 1;
  userId: string;
  passwordWrappedKey: WrappedVaultKey;
  recoveryWrappedKey: WrappedVaultKey;
  vaultPayload: {
    iv: string;
    ciphertext: string;
  };
  revision: number;
  updatedAt: string;
};

export type VaultEnvelope = LegacyVaultEnvelope | import("./lib/hv1").Hv1Envelope;

export const emptyVault = (): VaultData => ({
  version: 1,
  accounts: [],
  totpSecret: "",
  unlockCredentialId: ""
});
