import { argon2id } from "./vendor/hash-wasm.esm.js";

const FORMAT = "hv1";
const MEMORY_KIB = 65536;
const TIME_COST = 3;
const PARALLELISM = 4;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

const asBuffer = (bytes) => {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
};
const toBase64 = (bytes) => btoa(String.fromCharCode(...bytes));
const fromBase64 = (value) => Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
const randomBytes = (size) => {
  const bytes = new Uint8Array(size);
  crypto.getRandomValues(bytes);
  return bytes;
};
const aad = (kind, objectId, revision) => encoder.encode(`${FORMAT}|${kind}|${objectId}|${revision}`);

const derive = async (secret, salt, memoryKib, timeCost, parallelism) => {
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

const importAes = (raw) => crypto.subtle.importKey("raw", asBuffer(raw), "AES-GCM", true, ["encrypt", "decrypt"]);

const seal = async (key, plaintext, associated) => {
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

const openSealed = async (key, payload, associated) =>
  new Uint8Array(
    await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: asBuffer(fromBase64(payload.nonce)), additionalData: asBuffer(associated) },
      await importAes(key),
      asBuffer(fromBase64(payload.ciphertext))
    )
  );

const wrapUvk = async (uvk, secret, vaultId, kind) => {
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

const unwrapUvk = async (wrapped, secret, vaultId, kind) => {
  const wrapping = await derive(secret, fromBase64(wrapped.salt), wrapped.memoryKib, wrapped.timeCost, wrapped.parallelism);
  return openSealed(wrapping, wrapped, aad(kind, vaultId, 0));
};

export const isHv1 = (envelope) => envelope && envelope.format === FORMAT;

export const decryptHv1 = async (envelope, uvk) => {
  const meta = JSON.parse(decoder.decode(await openSealed(uvk, envelope.meta, aad("meta", envelope.vaultId, envelope.revision))));
  const accounts = [];
  const tombstones = [];
  for (const item of envelope.items || []) {
    const plaintext = await openSealed(uvk, item, aad("item", item.id, item.revision));
    if (item.deleted) {
      tombstones.push({ id: item.id, revision: item.revision, deleted: true });
      continue;
    }
    accounts.push(JSON.parse(decoder.decode(plaintext)));
  }
  return {
    version: 1,
    accounts,
    tombstones,
    totpSecret: "",
    unlockCredentialId: "",
    billingEmail: meta.billingEmail || "",
    rotationDays: meta.rotationDays || 90
  };
};

export const resealHv1 = async (envelope, uvk, vault) => {
  const items = [];
  const seen = new Set();
  for (const account of vault.accounts || []) {
    const revision = envelope.revision;
    const sealed = await seal(uvk, encoder.encode(JSON.stringify(account)), aad("item", account.id, revision));
    items.push({ id: account.id, revision, deleted: false, ...sealed });
    seen.add(account.id);
  }
  for (const tombstone of vault.tombstones || []) {
    if (!tombstone.id || seen.has(tombstone.id)) continue;
    const revision = tombstone.revision || envelope.revision;
    const sealed = await seal(uvk, new Uint8Array(), aad("item", tombstone.id, revision));
    items.push({ id: tombstone.id, revision, deleted: true, ...sealed });
  }
  const meta = await seal(
    uvk,
    encoder.encode(JSON.stringify({ totpSecret: "", unlockCredentialId: "", billingEmail: vault.billingEmail || "", rotationDays: vault.rotationDays || 90 })),
    aad("meta", envelope.vaultId, envelope.revision)
  );
  return { ...envelope, meta, items, updatedAt: new Date().toISOString() };
};

export const openHv1 = async (envelope, masterPassword) => {
  const uvk = await unwrapUvk(envelope.passwordWrappedUvk, masterPassword, envelope.vaultId, "password-wrap");
  return { vault: await decryptHv1(envelope, uvk), uvk };
};

export const openHv1WithRecovery = async (envelope, recoveryKey) => {
  const codes = recoveryKey.split(/\s+/).filter(Boolean);
  for (const wrapped of envelope.recoveryWrappedUvk || []) {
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

export const updateHv1 = async (envelope, uvk, vault) =>
  resealHv1({ ...envelope, revision: envelope.revision + 1 }, uvk, vault);

export const resetHv1Password = async (envelope, recoveryKey, newMasterPassword) => {
  const opened = await openHv1WithRecovery(envelope, recoveryKey);
  const next = {
    ...envelope,
    passwordWrappedUvk: await wrapUvk(opened.uvk, newMasterPassword, envelope.vaultId, "password-wrap"),
    revision: envelope.revision + 1
  };
  return { envelope: await resealHv1(next, opened.uvk, opened.vault), uvk: opened.uvk, vault: opened.vault };
};
