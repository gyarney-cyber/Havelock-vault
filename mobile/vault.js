import { isHv1, openHv1, openHv1WithRecovery, resetHv1Password, updateHv1 } from "./hv1.js";

const $ = (id) => document.querySelector(id);
const state = {
  keys: null,
  email: "",
  api: "",
  envelope: null,
  vault: null,
  uvk: null,
  password: "",
  selectedId: null,
  lockTimer: 0
};

const b64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const fromB64 = (value) => Uint8Array.from(atob(value), (character) => character.charCodeAt(0));

const loadKeys = async () => {
  const stored = localStorage.getItem("havelock-phone-keys");
  if (stored) return JSON.parse(stored);
  const signing = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const wrapping = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const keys = {
    signPrivateJwk: await crypto.subtle.exportKey("jwk", signing.privateKey),
    signPublicKey: b64(await crypto.subtle.exportKey("raw", signing.publicKey)),
    hpkePublicKey: b64(await crypto.subtle.exportKey("raw", wrapping.publicKey))
  };
  localStorage.setItem("havelock-phone-keys", JSON.stringify(keys));
  return keys;
};

const signedHeaders = async (method, path, body = "") => {
  const keys = state.keys;
  const timestamp = String(Date.now() / 1000);
  const nonce = [...crypto.getRandomValues(new Uint8Array(16))].map((byte) => byte.toString(16).padStart(2, "0")).join("");
  const digest = [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(body)))]
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
  const message = `${method.toUpperCase()}\n${path}\n${timestamp}\n${nonce}\n${digest}`;
  const privateKey = await crypto.subtle.importKey("jwk", keys.signPrivateJwk, { name: "Ed25519" }, false, ["sign"]);
  return {
    "X-Havelock-Device": keys.deviceId || "",
    "X-Havelock-Timestamp": timestamp,
    "X-Havelock-Nonce": nonce,
    "X-Havelock-Signature": b64(await crypto.subtle.sign({ name: "Ed25519" }, privateKey, new TextEncoder().encode(message)))
  };
};

const apiFetch = async (path, options = {}) => {
  const body = options.body || "";
  const headers = {
    ...(options.headers || {}),
    ...(await signedHeaders(options.method || "GET", path.split("?")[0], body))
  };
  const response = await fetch(`${state.api}${path}`, { ...options, headers });
  return response;
};

const show = (name) => {
  for (const screen of document.querySelectorAll("[data-screen]")) {
    screen.hidden = screen.dataset.screen !== name;
  }
};

const lock = () => {
  state.vault = null;
  state.uvk = null;
  state.password = "";
  state.envelope = null;
  show("unlock");
  $("#status").textContent = "Vault locked.";
};

const armLock = () => {
  window.clearTimeout(state.lockTimer);
  state.lockTimer = window.setTimeout(lock, 120000);
};

const renderList = () => {
  const list = $("#items");
  list.innerHTML = "";
  for (const account of state.vault.accounts) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "item";
    button.textContent = `${account.service || "Login"} · ${account.username || ""}`;
    button.addEventListener("click", () => editItem(account.id));
    list.append(button);
  }
};

const editItem = (id) => {
  const account = state.vault.accounts.find((item) => item.id === id) || {
    id: crypto.randomUUID(),
    service: "",
    username: "",
    password: "",
    url: "",
    notes: "",
    totpSecret: ""
  };
  state.selectedId = account.id;
  $("#service").value = account.service || "";
  $("#username").value = account.username || "";
  $("#password").value = account.password || "";
  $("#url").value = account.url || "";
  $("#notes").value = account.notes || "";
  $("#totp").value = account.totpSecret || "";
  show("edit");
};

const saveItem = async () => {
  const next = {
    id: state.selectedId,
    service: $("#service").value.trim(),
    username: $("#username").value.trim(),
    password: $("#password").value,
    url: $("#url").value.trim(),
    uris: $("#url").value.trim() ? [$("#url").value.trim()] : [],
    notes: $("#notes").value,
    totpSecret: $("#totp").value.trim(),
    updatedAt: new Date().toISOString()
  };
  state.vault.accounts = [...state.vault.accounts.filter((item) => item.id !== next.id), next];
  state.vault.tombstones = (state.vault.tombstones || []).filter((stone) => stone.id !== next.id);
  await persist();
  renderList();
  show("vault");
};

const deleteItem = async () => {
  if (!state.selectedId) return;
  state.vault.accounts = state.vault.accounts.filter((item) => item.id !== state.selectedId);
  state.vault.tombstones = [...(state.vault.tombstones || []), { id: state.selectedId, deleted: true }];
  await persist();
  renderList();
  show("vault");
};

const persist = async () => {
  state.envelope = await updateHv1(state.envelope, state.uvk, state.vault);
  localStorage.setItem("havelock-phone-envelope", JSON.stringify(state.envelope));
  const path = `/vaults/${state.email}`;
  const body = JSON.stringify(state.envelope);
  const response = await apiFetch(path, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body
  });
  if (!response.ok) {
    const payload = await response.json().catch(() => ({}));
    throw new Error(payload.detail || "Could not sync the vault.");
  }
  armLock();
};

const pullAndOpen = async (password) => {
  const path = `/vaults/${state.email}`;
  const response = await apiFetch(path);
  if (response.status === 404) throw new Error("No shared vault exists for this email yet.");
  if (!response.ok) throw new Error("This phone is not trusted, or the server refused the download.");
  const envelope = await response.json();
  if (!isHv1(envelope)) throw new Error("The shared vault is not hv1.");
  const lastSeen = Number(localStorage.getItem(`havelock-revision-${state.email}`) || 0);
  if (lastSeen && envelope.revision < lastSeen) throw new Error("The server sent an older vault revision.");
  const opened = await openHv1(envelope, password);
  state.envelope = envelope;
  state.vault = opened.vault;
  state.uvk = opened.uvk;
  state.password = password;
  localStorage.setItem(`havelock-revision-${state.email}`, String(envelope.revision));
  localStorage.setItem("havelock-phone-envelope", JSON.stringify(envelope));
  renderList();
  show("vault");
  armLock();
};

$("#pair").addEventListener("click", async () => {
  try {
    const ticket = JSON.parse($("#qr").value);
    state.api = ticket.api;
    state.email = ticket.email;
    state.keys = await loadKeys();
    const claimed = await fetch(`${ticket.api}/pair/claim`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        ticketId: ticket.ticketId,
        secret: ticket.secret,
        deviceName: "Phone",
        platform: navigator.userAgent.includes("Android") ? "android" : "ios",
        signPublicKey: state.keys.signPublicKey,
        hpkePublicKey: state.keys.hpkePublicKey
      })
    });
    const body = await claimed.json();
    if (!claimed.ok) throw new Error(body.detail || "Pairing was rejected.");
    state.keys.deviceId = body.deviceId;
    localStorage.setItem("havelock-phone-keys", JSON.stringify(state.keys));
    $("#pair-status").textContent = `Waiting for desktop approval. Match code ${ticket.matchCode}.`;
    const poll = async () => {
      const status = await fetch(`${ticket.api}/pair/${ticket.ticketId}?secret=${encodeURIComponent(ticket.secret)}`);
      const payload = await status.json();
      if (payload.trusted) {
        localStorage.setItem("havelock-phone-session", JSON.stringify({ api: state.api, email: state.email }));
        $("#pair-status").textContent = "This phone is trusted. Unlock the vault with the master password.";
        show("unlock");
        return;
      }
      window.setTimeout(() => void poll(), 1500);
    };
    void poll();
  } catch (error) {
    $("#pair-status").textContent = error instanceof Error ? error.message : "Pairing failed.";
  }
});

$("#unlock").addEventListener("click", async () => {
  try {
    const session = JSON.parse(localStorage.getItem("havelock-phone-session") || "{}");
    state.api = $("#api").value.trim() || session.api;
    state.email = $("#email").value.trim().toLowerCase() || session.email;
    state.keys = await loadKeys();
    if (!state.keys.deviceId) throw new Error("Pair this phone before unlocking the shared vault.");
    await pullAndOpen($("#master").value);
    $("#master").value = "";
  } catch (error) {
    $("#unlock-status").textContent = error instanceof Error ? error.message : "Unlock failed.";
  }
});

$("#recover").addEventListener("click", async () => {
  try {
    const session = JSON.parse(localStorage.getItem("havelock-phone-session") || "{}");
    state.api = $("#api").value.trim() || session.api;
    state.email = $("#email").value.trim().toLowerCase() || session.email;
    state.keys = await loadKeys();
    const path = `/vaults/${state.email}`;
    const response = await apiFetch(path);
    const envelope = await response.json();
    const reset = await resetHv1Password(envelope, $("#recovery").value, $("#new-master").value);
    state.envelope = reset.envelope;
    const put = await apiFetch(path, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(reset.envelope)
    });
    if (!put.ok) throw new Error("Could not save the reset vault.");
    $("#unlock-status").textContent = "Master password reset. Unlock with the new password.";
  } catch (error) {
    $("#unlock-status").textContent = error instanceof Error ? error.message : "Recovery failed.";
  }
});

$("#new-item").addEventListener("click", () => editItem(""));
$("#save-item").addEventListener("click", () => void saveItem().catch((error) => {
  $("#vault-status").textContent = error.message;
}));
$("#delete-item").addEventListener("click", () => void deleteItem().catch((error) => {
  $("#vault-status").textContent = error.message;
}));
$("#sync").addEventListener("click", () => void pullAndOpen(state.password).catch((error) => {
  $("#vault-status").textContent = error.message;
}));
$("#lock").addEventListener("click", lock);
$("#export").addEventListener("click", () => {
  const blob = new Blob([JSON.stringify(state.envelope, null, 2)], { type: "application/json" });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = "havelock-vault.hv1.json";
  link.click();
});
$("#copy-totp").addEventListener("click", async () => {
  const secret = $("#totp").value.trim();
  if (!secret) return;
  $("#vault-status").textContent = "Item authenticator secrets stay on this phone. Use the desktop or a later native app for live codes.";
});

document.addEventListener("visibilitychange", () => {
  if (document.hidden && state.vault) lock();
});

const session = JSON.parse(localStorage.getItem("havelock-phone-session") || "null");
state.keys = await loadKeys();
if (session?.api && session?.email && state.keys.deviceId) {
  $("#api").value = session.api;
  $("#email").value = session.email;
  show("unlock");
} else {
  show("pair");
}
