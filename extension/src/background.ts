import { VaultData, VaultEnvelope } from "../../web/src/types";
import { decryptVaultData, unlockWithMasterPassword, updateVaultPayload } from "../../web/src/lib/crypto";
import { newId } from "../../web/src/lib/id";
import { accountMatchesOrigin, originOf } from "../../web/src/lib/originMatch";
import { mergeVaults } from "../../web/src/lib/vaultMerge";

type Session = {
  email: string;
  apiBase: string;
  keyRaw: string;
  envelope: VaultEnvelope;
  vault: VaultData;
  lastActive: number;
};

type DeviceKeys = {
  deviceId?: string;
  email?: string;
  signPrivateJwk: JsonWebKey;
  signPublicKey: string;
  hpkePublicKey: string;
};

const SESSION_KEY = "havelock-session";
const API_KEY = "havelock-api";
const DEVICE_KEY = "havelock-device";
const IDLE_MS = 120000;
const DEFAULT_API = "https://127.0.0.1:8443";

const toBase64 = (bytes: Uint8Array): string => btoa(String.fromCharCode(...bytes));
const fromBase64 = (value: string): Uint8Array => Uint8Array.from(atob(value), (character) => character.charCodeAt(0));

const readSession = async (): Promise<Session | null> => {
  const stored = await chrome.storage.session.get(SESSION_KEY);
  if (!stored[SESSION_KEY]) return null;
  const session = JSON.parse(stored[SESSION_KEY]) as Session;
  if (Date.now() - session.lastActive > IDLE_MS) {
    await chrome.storage.session.remove(SESSION_KEY);
    return null;
  }
  return session;
};

const writeSession = async (session: Session): Promise<void> => {
  await chrome.storage.session.set({
    [SESSION_KEY]: JSON.stringify({ ...session, lastActive: Date.now() })
  });
};

const importKey = (keyRaw: string): Promise<CryptoKey> => {
  const raw = fromBase64(keyRaw);
  const copy = new Uint8Array(raw.byteLength);
  copy.set(raw);
  return crypto.subtle.importKey("raw", copy, "AES-GCM", true, ["encrypt", "decrypt"]);
};

const loadDevice = async (): Promise<DeviceKeys> => {
  const stored = await chrome.storage.local.get(DEVICE_KEY);
  const existing = stored[DEVICE_KEY] as DeviceKeys | undefined;
  if (existing?.signPrivateJwk && existing.signPublicKey) return existing;
  const signing = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const wrapping = (await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"])) as CryptoKeyPair;
  const keys: DeviceKeys = {
    signPrivateJwk: await crypto.subtle.exportKey("jwk", signing.privateKey),
    signPublicKey: btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.exportKey("raw", signing.publicKey)))),
    hpkePublicKey: btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.exportKey("raw", wrapping.publicKey))))
  };
  await chrome.storage.local.set({ [DEVICE_KEY]: keys });
  return keys;
};

const signedHeaders = async (apiBase: string, email: string, method: string, path: string, body = "") => {
  const keys = await loadDevice();
  if (!keys.deviceId || keys.email !== email) {
    throw new Error("Pair this extension from the desktop or phone before unlocking.");
  }
  const timestamp = String(Date.now() / 1000);
  const nonce = [...crypto.getRandomValues(new Uint8Array(16))].map((byte) => byte.toString(16).padStart(2, "0")).join("");
  const digest = [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(body)))]
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
  const message = `${method.toUpperCase()}\n${path}\n${timestamp}\n${nonce}\n${digest}`;
  const privateKey = await crypto.subtle.importKey("jwk", keys.signPrivateJwk, { name: "Ed25519" }, false, ["sign"]);
  const signature = btoa(
    String.fromCharCode(...new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, privateKey, new TextEncoder().encode(message))))
  );
  return {
    "X-Havelock-Device": keys.deviceId,
    "X-Havelock-Timestamp": timestamp,
    "X-Havelock-Nonce": nonce,
    "X-Havelock-Signature": signature
  };
};

const pullVault = async (apiBase: string, email: string): Promise<VaultEnvelope | null> => {
  const path = `/vaults/${email}`;
  const response = await fetch(`${apiBase}${path}`, {
    headers: await signedHeaders(apiBase, email, "GET", path)
  });
  if (response.status === 404) return null;
  if (!response.ok) throw new Error("Could not load the encrypted vault.");
  return response.json();
};

const pushVault = async (apiBase: string, envelope: VaultEnvelope): Promise<VaultEnvelope> => {
  const path = `/vaults/${envelope.userId}`;
  const body = JSON.stringify(envelope);
  const response = await fetch(`${apiBase}${path}`, {
    method: "PUT",
    headers: {
      "Content-Type": "application/json",
      ...(await signedHeaders(apiBase, envelope.userId, "PUT", path, body))
    },
    body
  });
  if (!response.ok) throw new Error("Could not sync the encrypted vault.");
  return response.json();
};

const pairExtension = async (ticketJson: string): Promise<string> => {
  const ticket = JSON.parse(ticketJson) as {
    api: string;
    email: string;
    ticketId: string;
    secret: string;
    matchCode: string;
  };
  const keys = await loadDevice();
  const claimed = await fetch(`${ticket.api.replace(/\/$/, "")}/pair/claim`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      ticketId: ticket.ticketId,
      secret: ticket.secret,
      deviceName: "Browser extension",
      platform: "extension",
      signPublicKey: keys.signPublicKey,
      hpkePublicKey: keys.hpkePublicKey
    })
  });
  const body = (await claimed.json()) as { deviceId?: string; detail?: string };
  if (!claimed.ok || !body.deviceId) throw new Error(body.detail || "Pairing was rejected.");
  await chrome.storage.local.set({
    [DEVICE_KEY]: { ...keys, deviceId: body.deviceId, email: ticket.email.trim().toLowerCase() },
    [API_KEY]: ticket.api.replace(/\/$/, "")
  });
  return `Waiting for approval. Match code ${ticket.matchCode}. Ticket ${ticket.ticketId}. Secret stays in this popup only until approval.`;
};

const pairingStatus = async (ticketJson: string): Promise<string> => {
  const ticket = JSON.parse(ticketJson) as { api: string; ticketId: string; secret: string };
  const response = await fetch(`${ticket.api.replace(/\/$/, "")}/pair/${ticket.ticketId}?secret=${encodeURIComponent(ticket.secret)}`);
  const payload = (await response.json()) as { trusted?: boolean };
  return payload.trusted ? "This extension is trusted. Unlock with the master password." : "Still waiting for desktop or phone approval.";
};

const unlock = async (email: string, masterPassword: string, apiBase: string): Promise<string> => {
  const normalized = email.trim().toLowerCase();
  const base = apiBase.replace(/\/$/, "") || DEFAULT_API;
  const envelope = await pullVault(base, normalized);
  if (!envelope) throw new Error("No encrypted vault exists for that email yet. Create it in HAVELOCK first.");
  const key = await unlockWithMasterPassword(envelope, masterPassword);
  const vault = await decryptVaultData(key, envelope);
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", key));
  await chrome.storage.local.set({ [API_KEY]: base });
  await writeSession({ email: normalized, apiBase: base, keyRaw: toBase64(raw), envelope, vault, lastActive: Date.now() });
  return `Unlocked. ${vault.accounts.length} encrypted login${vault.accounts.length === 1 ? "" : "s"}.`;
};

const saveLogin = async (login: { origin: string; username: string; password: string; url: string }): Promise<string> => {
  const session = await readSession();
  if (!session) throw new Error("Unlock HAVELOCK in the extension first.");
  if (!login.username.trim() || !login.password) throw new Error("Username and password are required.");
  const origin = originOf(login.url || login.origin);
  if (!origin) throw new Error("The page origin is not valid.");
  const key = await importKey(session.keyRaw);
  const remote = await pullVault(session.apiBase, session.email);
  let vault = session.vault;
  let envelope = session.envelope;
  if (remote && remote.revision >= envelope.revision) {
    vault = await decryptVaultData(key, remote);
    envelope = remote;
  }
  const existing = vault.accounts.find(
    (account) => accountMatchesOrigin(account, origin) && account.username.trim().toLowerCase() === login.username.trim().toLowerCase()
  );
  const nextAccount = {
    id: existing?.id ?? newId(),
    service: existing?.service || origin,
    username: login.username.trim(),
    password: login.password,
    url: login.url,
    uris: existing?.uris ?? [],
    notes: existing?.notes ?? "",
    totpSecret: existing?.totpSecret ?? "",
    updatedAt: new Date().toISOString()
  };
  vault = {
    ...vault,
    accounts: existing ? vault.accounts.map((account) => (account.id === existing.id ? nextAccount : account)) : [...vault.accounts, nextAccount]
  };
  const next = await updateVaultPayload(envelope, key, vault);
  const synced = await pushVault(session.apiBase, next);
  await writeSession({ ...session, envelope: synced, vault, lastActive: Date.now() });
  return `Saved ${origin} in the encrypted vault.`;
};

const alreadySaved = async (origin: string, username: string, password: string): Promise<boolean> => {
  const session = await readSession();
  if (!session) return false;
  return session.vault.accounts.some(
    (account) =>
      accountMatchesOrigin(account, origin) &&
      account.username.trim().toLowerCase() === username.trim().toLowerCase() &&
      account.password === password
  );
};

const fillPage = async (tabId: number, pageUrl: string): Promise<string> => {
  const session = await readSession();
  if (!session) throw new Error("Unlock HAVELOCK in the extension first.");
  const match = session.vault.accounts.find((account) => accountMatchesOrigin(account, pageUrl));
  if (!match) throw new Error("No saved login matches this origin.");
  await chrome.scripting.executeScript({
    target: { tabId },
    args: [match.username, match.password],
    func: (username: string, password: string) => {
      const visible = (field: HTMLInputElement | null) =>
        Boolean(field && field.type !== "hidden" && field.offsetParent !== null && !field.disabled && !field.readOnly);
      const passwordField = [...document.querySelectorAll('input[type="password"]')].find((field) =>
        visible(field as HTMLInputElement)
      ) as HTMLInputElement | undefined;
      const usernameField = [...document.querySelectorAll("input")].find((field) => {
        const input = field as HTMLInputElement;
        return (
          visible(input) &&
          (input.type === "email" || input.autocomplete === "username" || /user|email/i.test(input.name || input.id || ""))
        );
      }) as HTMLInputElement | undefined;
      if (usernameField) {
        usernameField.value = username;
        usernameField.dispatchEvent(new Event("input", { bubbles: true }));
      }
      if (passwordField) {
        passwordField.value = password;
        passwordField.dispatchEvent(new Event("input", { bubbles: true }));
      }
    }
  });
  await writeSession(session);
  return `Filled ${originOf(pageUrl)}.`;
};

const refreshSession = async (): Promise<void> => {
  const session = await readSession();
  if (!session) return;
  const remote = await pullVault(session.apiBase, session.email);
  if (!remote) return;
  if (remote.revision < session.envelope.revision) {
    await chrome.storage.session.remove(SESSION_KEY);
    return;
  }
  const key = await importKey(session.keyRaw);
  const remoteVault = await decryptVaultData(key, remote);
  const merged = mergeVaults(session.vault, remoteVault);
  const same =
    JSON.stringify(merged.accounts) === JSON.stringify(remoteVault.accounts) && remote.revision >= session.envelope.revision;
  if (same) {
    await writeSession({ ...session, envelope: remote, vault: remoteVault, lastActive: session.lastActive });
    return;
  }
  const next = await updateVaultPayload(remote.revision >= session.envelope.revision ? remote : session.envelope, key, merged);
  const synced = await pushVault(session.apiBase, next);
  await writeSession({ ...session, envelope: synced, vault: merged, lastActive: session.lastActive });
};

void chrome.alarms.create("havelock-sync", { periodInMinutes: 1 });
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "havelock-sync") void refreshSession().catch(() => undefined);
});
chrome.runtime.onStartup.addListener(() => {
  void chrome.alarms.create("havelock-sync", { periodInMinutes: 1 });
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const run = async () => {
    if (message.type === "status") {
      const session = await readSession();
      const stored = await chrome.storage.local.get([API_KEY, DEVICE_KEY]);
      const device = stored[DEVICE_KEY] as DeviceKeys | undefined;
      return {
        unlocked: Boolean(session),
        paired: Boolean(device?.deviceId),
        email: session?.email ?? device?.email ?? "",
        apiBase: (stored[API_KEY] as string) || DEFAULT_API
      };
    }
    if (message.type === "pair") return { ok: true, message: await pairExtension(message.ticket) };
    if (message.type === "pair-status") return { ok: true, message: await pairingStatus(message.ticket) };
    if (message.type === "unlock") return { ok: true, message: await unlock(message.email, message.password, message.apiBase) };
    if (message.type === "lock") {
      await chrome.storage.session.remove(SESSION_KEY);
      return { ok: true, message: "Locked on this browser." };
    }
    if (message.type === "known") return { same: await alreadySaved(message.origin, message.username, message.password) };
    if (message.type === "save") {
      if (sender.frameId && sender.frameId !== 0) return { ok: false, message: "HAVELOCK does not save from a framed page." };
      if (sender.origin && originOf(sender.origin) !== originOf(message.origin)) {
        return { ok: false, message: "The page origin did not match." };
      }
      return {
        ok: true,
        message: await saveLogin({
          origin: message.origin,
          username: message.username,
          password: message.password,
          url: message.url
        })
      };
    }
    if (message.type === "fill") {
      if (sender.frameId && sender.frameId !== 0) return { ok: false, message: "HAVELOCK does not fill a framed page." };
      let tabId = sender.tab?.id;
      let tabUrl = sender.tab?.url || message.url;
      if (!tabId) {
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        tabId = tab?.id;
        tabUrl = tab?.url || tabUrl;
      }
      if (!tabId || !tabUrl) return { ok: false, message: "No tab is available to fill." };
      if (originOf(tabUrl) !== originOf(message.origin || tabUrl)) {
        return { ok: false, message: "The page origin did not match." };
      }
      return { ok: true, message: await fillPage(tabId, tabUrl) };
    }
    return { ok: false, message: "Unknown request." };
  };
  run()
    .then(sendResponse)
    .catch((error: unknown) => sendResponse({ ok: false, message: error instanceof Error ? error.message : "HAVELOCK could not finish that." }));
  return true;
});
