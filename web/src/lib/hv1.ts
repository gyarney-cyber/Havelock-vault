import { argon2id } from "hash-wasm";

import type { VaultData } from "../types";

const FORMAT = "hv1";
const MEMORY_KIB = 65_536;
const TIME_COST = 3;
const PARALLELISM = 4;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

export type Hv1Envelope = {
  format: "hv1";
  userId: string;
  vaultId: string;
  revision: number;
  updatedAt: string;
  passwordWrappedUvk: WrappedUvk;
  recoveryWrappedUvk: Array<WrappedUvk & { id: string }>;
  meta: Sealed;
  items: Array<Sealed & { id: string; revision: number; deleted: boolean }>;
  collections: unknown[];
  devices: unknown[];
  auditHead: string;
};

type WrappedUvk = {
  kdf: "argon2id";
  memoryKib: number;
  timeCost: number;
  parallelism: number;
  salt: string;
  nonce: string;
  ciphertext: string;
};

type Sealed = { nonce: string; ciphertext: string };

const asBuffer = (bytes: Uint8Array): ArrayBuffer => {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
};

const toBase64 = (bytes: Uint8Array): string => btoa(String.fromCharCode(...bytes));
const fromBase64 = (value: string): Uint8Array => Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
const randomBytes = (size: number): Uint8Array => {
  const bytes = new Uint8Array(size);
  crypto.getRandomValues(bytes);
  return bytes;
};

const aad = (kind: string, objectId: string, revision: number): Uint8Array =>
  encoder.encode(`${FORMAT}|${kind}|${objectId}|${revision}`);

const derive = async (secret: string, salt: Uint8Array, memoryKib: number, timeCost: number, parallelism: number) => {
  if (!secret) throw new Error("Secret cannot be blank.");
  return argon2id({
    password: secret,
    salt,
    iterations: timeCost,
    memorySize: memoryKib,
    parallelism,
    hashLength: 32,
    outputType: "binary"
  });
};

const importAes = (raw: Uint8Array): Promise<CryptoKey> =>
  crypto.subtle.importKey("raw", asBuffer(raw), "AES-GCM", true, ["encrypt", "decrypt"]);

const seal = async (key: Uint8Array, plaintext: Uint8Array, associated: Uint8Array): Promise<Sealed> => {
  const nonce = randomBytes(12);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: asBuffer(nonce), additionalData: asBuffer(associated) },
      await importAes(key),
      asBuffer(plaintext)
    )
  );
  return { nonce: toBase64(nonce), ciphertext: toBase64(ciphertext) };
};

const openSealed = async (key: Uint8Array, payload: Sealed, associated: Uint8Array): Promise<Uint8Array> =>
  new Uint8Array(
    await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: asBuffer(fromBase64(payload.nonce)), additionalData: asBuffer(associated) },
      await importAes(key),
      asBuffer(fromBase64(payload.ciphertext))
    )
  );

const wrapUvk = async (uvk: Uint8Array, secret: string, vaultId: string, kind: string): Promise<WrappedUvk> => {
  const salt = randomBytes(16);
  const wrapping = await derive(secret, salt, MEMORY_KIB, TIME_COST, PARALLELISM);
  const sealed = await seal(wrapping, uvk, aad(kind, vaultId, 0));
  return {
    kdf: "argon2id",
    memoryKib: MEMORY_KIB,
    timeCost: TIME_COST,
    parallelism: PARALLELISM,
    salt: toBase64(salt),
    nonce: sealed.nonce,
    ciphertext: sealed.ciphertext
  };
};

const unwrapUvk = async (wrapped: WrappedUvk, secret: string, vaultId: string, kind: string): Promise<Uint8Array> => {
  const wrapping = await derive(secret, fromBase64(wrapped.salt), wrapped.memoryKib, wrapped.timeCost, wrapped.parallelism);
  return openSealed(wrapping, wrapped, aad(kind, vaultId, 0));
};

export const isHv1 = (envelope: { format?: string; version?: number }): envelope is Hv1Envelope => envelope.format === FORMAT;

const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

export const generateRecoveryCodes = (count = 8): string[] =>
  Array.from({ length: count }, () => {
    const bytes = randomBytes(16);
    let value = 0n;
    bytes.forEach((byte) => {
      value = (value << 8n) + BigInt(byte);
    });
    let raw = "";
    for (let index = 0; index < 26; index += 1) {
      raw = crockford[Number(value & 31n)] + raw;
      value >>= 5n;
    }
    return raw.match(/.{1,4}/g)?.join("-") ?? raw;
  });

export const resealHv1 = async (envelope: Hv1Envelope, uvk: Uint8Array, vault: VaultData): Promise<Hv1Envelope> => {
  const items = await Promise.all(
    vault.accounts.map(async (account) => {
      const revision = envelope.revision;
      const sealed = await seal(uvk, encoder.encode(JSON.stringify(account)), aad("item", account.id, revision));
      return { id: account.id, revision, deleted: false, ...sealed };
    })
  );
  const meta = await seal(
    uvk,
    encoder.encode(
      JSON.stringify({
        totpSecret: vault.totpSecret,
        unlockCredentialId: vault.unlockCredentialId,
        billingEmail: "",
        rotationDays: 90
      })
    ),
    aad("meta", envelope.vaultId, envelope.revision)
  );
  return { ...envelope, meta, items, updatedAt: new Date().toISOString() };
};

export const createHv1Envelope = async (
  userId: string,
  masterPassword: string,
  vault: VaultData
): Promise<{ envelope: Hv1Envelope; recoveryKey: string; uvk: Uint8Array }> => {
  const uvk = randomBytes(32);
  const vaultId = crypto.randomUUID().replace(/-/g, "");
  const codes = generateRecoveryCodes();
  const envelope: Hv1Envelope = {
    format: "hv1",
    userId,
    vaultId,
    revision: 1,
    updatedAt: new Date().toISOString(),
    passwordWrappedUvk: await wrapUvk(uvk, masterPassword, vaultId, "password-wrap"),
    recoveryWrappedUvk: await Promise.all(
      codes.map(async (code) => ({ id: crypto.randomUUID(), ...(await wrapUvk(uvk, code, vaultId, "recovery-wrap")) }))
    ),
    meta: { nonce: "", ciphertext: "" },
    items: [],
    collections: [],
    devices: [],
    auditHead: ""
  };
  return { envelope: await resealHv1(envelope, uvk, vault), recoveryKey: codes.join("\n"), uvk };
};

export const openHv1 = async (envelope: Hv1Envelope, masterPassword: string): Promise<{ vault: VaultData; uvk: Uint8Array }> => {
  const uvk = await unwrapUvk(envelope.passwordWrappedUvk, masterPassword, envelope.vaultId, "password-wrap");
  return { vault: await decryptHv1(envelope, uvk), uvk };
};

export const openHv1WithRecovery = async (
  envelope: Hv1Envelope,
  recoveryKey: string
): Promise<{ vault: VaultData; uvk: Uint8Array }> => {
  const codes = recoveryKey.split(/\s+/).filter(Boolean);
  for (const wrapped of envelope.recoveryWrappedUvk) {
    for (const code of codes.length ? codes : [recoveryKey]) {
      try {
        const uvk = await unwrapUvk(wrapped, code, envelope.vaultId, "recovery-wrap");
        return { vault: await decryptHv1(envelope, uvk), uvk };
      } catch {
        continue;
      }
    }
  }
  throw new Error("Recovery code could not unlock this vault.");
};

export const decryptHv1 = async (envelope: Hv1Envelope, uvk: Uint8Array): Promise<VaultData> => {
  const meta = JSON.parse(decoder.decode(await openSealed(uvk, envelope.meta, aad("meta", envelope.vaultId, envelope.revision)))) as {
    totpSecret?: string;
    unlockCredentialId?: string;
  };
  const accounts = [];
  for (const item of envelope.items) {
    if (item.deleted) continue;
    try {
      const plaintext = decoder.decode(await openSealed(uvk, item, aad("item", item.id, item.revision)));
      accounts.push(JSON.parse(plaintext));
    } catch {
      throw new Error("Ciphertext could not be decrypted.");
    }
  }
  return {
    version: 1,
    accounts,
    totpSecret: meta.totpSecret ?? "",
    unlockCredentialId: meta.unlockCredentialId ?? ""
  };
};

export const updateHv1 = async (envelope: Hv1Envelope, uvk: Uint8Array, vault: VaultData): Promise<Hv1Envelope> =>
  resealHv1({ ...envelope, revision: envelope.revision + 1 }, uvk, vault);

export const resetHv1Password = async (
  envelope: Hv1Envelope,
  recoveryKey: string,
  newMasterPassword: string
): Promise<{ envelope: Hv1Envelope; uvk: Uint8Array; vault: VaultData }> => {
  const codes = recoveryKey.split(/\s+/).filter(Boolean);
  let uvk: Uint8Array | null = null;
  for (const wrapped of envelope.recoveryWrappedUvk) {
    for (const code of codes.length ? codes : [recoveryKey]) {
      try {
        uvk = await unwrapUvk(wrapped, code, envelope.vaultId, "recovery-wrap");
        break;
      } catch {
        uvk = null;
      }
    }
    if (uvk) break;
  }
  if (!uvk) throw new Error("Recovery code could not unlock this vault.");
  const vault = await decryptHv1(envelope, uvk);
  const next = {
    ...envelope,
    passwordWrappedUvk: await wrapUvk(uvk, newMasterPassword, envelope.vaultId, "password-wrap"),
    revision: envelope.revision + 1
  };
  return { envelope: await resealHv1(next, uvk, vault), uvk, vault };
};

export const uvkToCryptoKey = (uvk: Uint8Array): Promise<CryptoKey> => importAes(uvk);
