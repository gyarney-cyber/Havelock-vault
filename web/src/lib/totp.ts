/** HAVELOCK's own TOTP. The secret stays inside the encrypted vault. */

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export const generateTotpSecret = (): string => {
  const bytes = new Uint8Array(20);
  crypto.getRandomValues(bytes);
  let bits = "";
  for (const byte of bytes) bits += byte.toString(2).padStart(8, "0");
  let secret = "";
  for (let index = 0; index < bits.length; index += 5) {
    secret += ALPHABET[Number.parseInt(bits.slice(index, index + 5).padEnd(5, "0"), 2)];
  }
  return secret;
};

const decodeBase32 = (secret: string): Uint8Array => {
  const cleaned = secret.replace(/=+$/g, "").toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = "";
  for (const character of cleaned) {
    const value = ALPHABET.indexOf(character);
    if (value < 0) continue;
    bits += value.toString(2).padStart(5, "0");
  }
  const bytes = new Uint8Array(Math.floor(bits.length / 8));
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(bits.slice(index * 8, index * 8 + 8), 2);
  }
  return bytes;
};

const hotp = async (secret: string, counter: number): Promise<string> => {
  const key = await crypto.subtle.importKey(
    "raw",
    decodeBase32(secret) as BufferSource,
    { name: "HMAC", hash: "SHA-1" },
    false,
    ["sign"]
  );
  const message = new Uint8Array(8);
  const view = new DataView(message.buffer);
  view.setUint32(4, counter);
  const digest = new Uint8Array(await crypto.subtle.sign("HMAC", key, message));
  const offset = digest[digest.length - 1] & 0x0f;
  const binary =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);
  return String(binary % 1_000_000).padStart(6, "0");
};

export const currentTotp = (secret: string, now = Date.now()): Promise<string> =>
  hotp(secret, Math.floor(now / 30_000));

export const totpMatches = async (secret: string, code: string, now = Date.now()): Promise<boolean> => {
  const digits = code.replace(/\D/g, "");
  if (digits.length !== 6 || !secret) return false;
  const step = Math.floor(now / 30_000);
  for (const counter of [step - 1, step, step + 1]) {
    if ((await hotp(secret, counter)) === digits) return true;
  }
  return false;
};

export const otpauthUri = (secret: string, account: string): string =>
  `otpauth://totp/HAVELOCK%20Vault:${encodeURIComponent(account || "vault")}?secret=${secret}&issuer=HAVELOCK%20Vault&algorithm=SHA1&digits=6&period=30`;
