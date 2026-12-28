import { LegacyVaultEnvelope, VaultData, VaultEnvelope, WrappedVaultKey, vaultSchema } from "../types";
import {
  createHv1Envelope,
  decryptHv1,
  isHv1,
  openHv1,
  openHv1WithRecovery,
  resetHv1Password,
  updateHv1,
  uvkToCryptoKey
} from "./hv1";

const KDF_ITERATIONS = 310_000;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

const recoveryWords = [
  "anchor",
  "bamboo",
  "canyon",
  "delta",
  "ember",
  "forest",
  "galaxy",
  "harbor",
  "island",
  "jungle",
  "kitten",
  "lantern",
  "meteor",
  "nectar",
  "oasis",
  "pebble",
  "quartz",
  "river",
  "summit",
  "thunder",
  "uplift",
  "velvet",
  "willow",
  "zephyr",
  "apricot",
  "beacon",
  "copper",
  "dawn",
  "evergreen",
  "falcon",
  "glacier",
  "hazel"
];

const asBuffer = (bytes: Uint8Array): ArrayBuffer => {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
};

const toBase64 = (bytes: Uint8Array): string =>
  btoa(String.fromCharCode(...bytes));

const fromBase64 = (value: string): Uint8Array =>
  Uint8Array.from(atob(value), (character) => character.charCodeAt(0));

const randomBytes = (size: number): Uint8Array => {
  const bytes = new Uint8Array(size);
  crypto.getRandomValues(bytes);
  return bytes;
};

const importAesKey = (rawKey: Uint8Array): Promise<CryptoKey> =>
  crypto.subtle.importKey("raw", asBuffer(rawKey), "AES-GCM", true, ["encrypt", "decrypt"]);

const exportKey = async (key: CryptoKey): Promise<Uint8Array> =>
  new Uint8Array(await crypto.subtle.exportKey("raw", key));

const deriveWrappingKey = async (
  secret: string,
  salt: Uint8Array,
  iterations = KDF_ITERATIONS
): Promise<CryptoKey> => {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    "PBKDF2",
    false,
    ["deriveKey"]
  );

  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: asBuffer(salt),
      iterations,
      hash: "SHA-256"
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
};

const encryptBytes = async (
  key: CryptoKey,
  plaintext: Uint8Array
): Promise<{ iv: string; ciphertext: string }> => {
  const iv = randomBytes(12);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: asBuffer(iv) }, key, asBuffer(plaintext))
  );
  return {
    iv: toBase64(iv),
    ciphertext: toBase64(ciphertext)
  };
};

const decryptBytes = async (
  key: CryptoKey,
  payload: { iv: string; ciphertext: string }
): Promise<Uint8Array> =>
  new Uint8Array(
    await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: asBuffer(fromBase64(payload.iv)) },
      key,
      asBuffer(fromBase64(payload.ciphertext))
    )
  );

const wrapVaultKey = async (
  vaultKey: CryptoKey,
  secret: string
): Promise<WrappedVaultKey> => {
  const salt = randomBytes(16);
  const wrappingKey = await deriveWrappingKey(secret, salt);
  const encrypted = await encryptBytes(wrappingKey, await exportKey(vaultKey));

  return {
    salt: toBase64(salt),
    iv: encrypted.iv,
    ciphertext: encrypted.ciphertext,
    iterations: KDF_ITERATIONS,
    kdf: "PBKDF2-SHA-256"
  };
};

const unwrapVaultKey = async (
  wrappedKey: WrappedVaultKey,
  secret: string
): Promise<CryptoKey> => {
  const wrappingKey = await deriveWrappingKey(
    secret,
    fromBase64(wrappedKey.salt),
    wrappedKey.iterations
  );
  const rawVaultKey = await decryptBytes(wrappingKey, wrappedKey);
  return importAesKey(rawVaultKey);
};

export const generateRecoveryKey = (): string => {
  const bytes = randomBytes(12);
  return Array.from(bytes)
    .map((byte) => recoveryWords[byte % recoveryWords.length])
    .join("-");
};

export const generatePassword = (length = 18): string => {
  const alphabet =
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+";
  const bytes = randomBytes(length);
  return Array.from(bytes)
    .map((byte) => alphabet[byte % alphabet.length])
    .join("");
};

export const getPasswordLevel = (password: string): number => {
  const hasAlpha = /[a-z]/i.test(password);
  const hasDigit = /\d/.test(password);
  const hasSpecial = /[^a-z0-9]/i.test(password);
  if (hasAlpha && hasDigit && hasSpecial) return 2;
  if (hasAlpha && hasDigit) return 1;
  return 0;
};

export const createVaultEnvelope = async (
  userId: string,
  masterPassword: string,
  vault: VaultData
): Promise<{ envelope: VaultEnvelope; recoveryKey: string; vaultKey: CryptoKey }> => {
  const created = await createHv1Envelope(userId, masterPassword, vault);
  return {
    envelope: created.envelope,
    recoveryKey: created.recoveryKey,
    vaultKey: await uvkToCryptoKey(created.uvk)
  };
};

const createLegacyVaultEnvelope = async (
  userId: string,
  masterPassword: string,
  vault: VaultData
): Promise<{ envelope: LegacyVaultEnvelope; recoveryKey: string; vaultKey: CryptoKey }> => {
  const vaultKey = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );
  const recoveryKey = generateRecoveryKey();
  const vaultPayload = await encryptVaultData(vaultKey, vault);
  const now = new Date().toISOString();

  return {
    recoveryKey,
    vaultKey,
    envelope: {
      version: 1,
      userId,
      passwordWrappedKey: await wrapVaultKey(vaultKey, masterPassword),
      recoveryWrappedKey: await wrapVaultKey(vaultKey, recoveryKey),
      vaultPayload,
      revision: 1,
      updatedAt: now
    }
  };
};

export const importVaultKey = (vaultKey: string): Promise<CryptoKey> => importAesKey(fromBase64(vaultKey));

export const unlockWithMasterPassword = async (
  envelope: VaultEnvelope,
  masterPassword: string
): Promise<CryptoKey> => {
  if (isHv1(envelope)) {
    const opened = await openHv1(envelope, masterPassword);
    return uvkToCryptoKey(opened.uvk);
  }
  return unwrapVaultKey(envelope.passwordWrappedKey, masterPassword);
};

export const unlockWithRecoveryKey = async (
  envelope: VaultEnvelope,
  recoveryKey: string
): Promise<CryptoKey> => {
  if (isHv1(envelope)) {
    const opened = await openHv1WithRecovery(envelope, recoveryKey);
    return uvkToCryptoKey(opened.uvk);
  }
  return unwrapVaultKey(envelope.recoveryWrappedKey, recoveryKey);
};

export const encryptVaultData = async (
  vaultKey: CryptoKey,
  vault: VaultData
): Promise<LegacyVaultEnvelope["vaultPayload"]> =>
  encryptBytes(vaultKey, encoder.encode(JSON.stringify(vault)));

export const decryptVaultData = async (
  vaultKey: CryptoKey,
  envelope: VaultEnvelope
): Promise<VaultData> => {
  if (isHv1(envelope)) {
    const raw = new Uint8Array(await crypto.subtle.exportKey("raw", vaultKey));
    return decryptHv1(envelope, raw);
  }
  const plaintext = await decryptBytes(vaultKey, envelope.vaultPayload);
  return vaultSchema.parse(JSON.parse(decoder.decode(plaintext)));
};

export const updateVaultPayload = async (
  envelope: VaultEnvelope,
  vaultKey: CryptoKey,
  vault: VaultData
): Promise<VaultEnvelope> => {
  if (isHv1(envelope)) {
    const raw = new Uint8Array(await crypto.subtle.exportKey("raw", vaultKey));
    return updateHv1(envelope, raw, vault);
  }
  return {
    ...envelope,
    vaultPayload: await encryptVaultData(vaultKey, vault),
    revision: envelope.revision + 1,
    updatedAt: new Date().toISOString()
  };
};

export const migrateLegacyEnvelope = async (
  envelope: VaultEnvelope,
  masterPassword: string
): Promise<{ envelope: VaultEnvelope; recoveryKey: string; vaultKey: CryptoKey; vault: VaultData }> => {
  if (isHv1(envelope)) {
    const key = await unlockWithMasterPassword(envelope, masterPassword);
    return {
      envelope,
      recoveryKey: "",
      vaultKey: key,
      vault: await decryptVaultData(key, envelope)
    };
  }
  const key = await unlockWithMasterPassword(envelope, masterPassword);
  const vault = await decryptVaultData(key, envelope);
  const created = await createVaultEnvelope(envelope.userId, masterPassword, vault);
  return { ...created, vault };
};

export const resetMasterPassword = async (
  envelope: VaultEnvelope,
  recoveryKey: string,
  newMasterPassword: string
): Promise<{ envelope: VaultEnvelope; vaultKey: CryptoKey }> => {
  if (isHv1(envelope)) {
    const reset = await resetHv1Password(envelope, recoveryKey, newMasterPassword);
    return { envelope: reset.envelope, vaultKey: await uvkToCryptoKey(reset.uvk) };
  }
  const vaultKey = await unlockWithRecoveryKey(envelope, recoveryKey);
  return {
    vaultKey,
    envelope: {
      ...envelope,
      passwordWrappedKey: await wrapVaultKey(vaultKey, newMasterPassword),
      revision: envelope.revision + 1,
      updatedAt: new Date().toISOString()
    }
  };
};
