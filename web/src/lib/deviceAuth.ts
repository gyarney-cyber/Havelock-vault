const STORE = "havelock-device";

type DeviceKeys = {
  deviceId?: string;
  email?: string;
  signPrivateJwk: JsonWebKey;
  signPublicKey: string;
  hpkePublicKey: string;
};

const b64 = (bytes: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(bytes)));

const loadOrCreate = async (): Promise<DeviceKeys> => {
  const stored = localStorage.getItem(STORE);
  if (stored) return JSON.parse(stored) as DeviceKeys;
  const signing = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const wrapping = (await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"])) as CryptoKeyPair;
  const keys: DeviceKeys = {
    signPrivateJwk: await crypto.subtle.exportKey("jwk", signing.privateKey),
    signPublicKey: b64(await crypto.subtle.exportKey("raw", signing.publicKey)),
    hpkePublicKey: b64(await crypto.subtle.exportKey("raw", wrapping.publicKey))
  };
  localStorage.setItem(STORE, JSON.stringify(keys));
  return keys;
};

const save = (keys: DeviceKeys) => localStorage.setItem(STORE, JSON.stringify(keys));

export const ensureDevice = async (apiBase: string, email: string): Promise<DeviceKeys> => {
  const keys = await loadOrCreate();
  if (keys.deviceId && keys.email === email) return keys;
  throw new Error("This browser is not trusted yet. Pair it from the desktop or phone.");
};

export const signedHeaders = async (
  apiBase: string,
  email: string,
  method: string,
  path: string,
  body = ""
): Promise<Record<string, string>> => {
  const keys = await ensureDevice(apiBase, email);
  const timestamp = String(Date.now() / 1000);
  const nonce = [...crypto.getRandomValues(new Uint8Array(16))].map((byte) => byte.toString(16).padStart(2, "0")).join("");
  const digest = [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(body)))]
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
  const message = `${method.toUpperCase()}\n${path}\n${timestamp}\n${nonce}\n${digest}`;
  const privateKey = await crypto.subtle.importKey("jwk", keys.signPrivateJwk, { name: "Ed25519" }, false, ["sign"]);
  const signature = b64(await crypto.subtle.sign({ name: "Ed25519" }, privateKey, new TextEncoder().encode(message)));
  return {
    "X-Havelock-Device": keys.deviceId ?? "",
    "X-Havelock-Timestamp": timestamp,
    "X-Havelock-Nonce": nonce,
    "X-Havelock-Signature": signature
  };
};
