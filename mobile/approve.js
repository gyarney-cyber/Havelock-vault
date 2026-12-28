const statusEl = document.querySelector("#status");
const matchEl = document.querySelector("#match");
const fingerprintEl = document.querySelector("#fingerprint");
const phoneEl = document.querySelector("#phone");

const b64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const fromB64 = (value) => Uint8Array.from(atob(value), (character) => character.charCodeAt(0));

const loadKeys = async () => {
  const stored = localStorage.getItem("havelock-phone-keys");
  if (stored) return JSON.parse(stored);
  const signing = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const wrapping = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const keys = {
    signPrivateKey: b64(await crypto.subtle.exportKey("pkcs8", signing.privateKey)),
    signPublicKey: b64(await crypto.subtle.exportKey("raw", signing.publicKey)),
    hpkePublicKey: b64(await crypto.subtle.exportKey("raw", wrapping.publicKey)),
    hpkePrivateKey: b64(await crypto.subtle.exportKey("pkcs8", wrapping.privateKey))
  };
  localStorage.setItem("havelock-phone-keys", JSON.stringify(keys));
  return keys;
};

const fingerprint = async (publicKey) => {
  const digest = await crypto.subtle.digest("SHA-256", fromB64(publicKey));
  const hex = [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
  return hex.slice(0, 16).match(/.{4}/g).join(" ");
};

document.querySelector("#claim").addEventListener("click", async () => {
  try {
    const ticket = JSON.parse(document.querySelector("#qr").value);
    const keys = await loadKeys();
    phoneEl.textContent = await fingerprint(keys.signPublicKey);
    fingerprintEl.textContent = ticket.fingerprint;
    matchEl.textContent = ticket.matchCode;
    const claimed = await fetch(`${ticket.api}/pair/claim`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        ticketId: ticket.ticketId,
        secret: ticket.secret,
        deviceName: "Phone",
        platform: navigator.userAgent.includes("Android") ? "android" : "ios",
        signPublicKey: keys.signPublicKey,
        hpkePublicKey: keys.hpkePublicKey
      })
    });
    const body = await claimed.json();
    if (!claimed.ok) throw new Error(body.detail || "Pairing was rejected.");
    statusEl.textContent = `Waiting for desktop approval. Confirm match code ${ticket.matchCode} on both screens.`;
    const poll = async () => {
      const state = await fetch(`${ticket.api}/pair/${ticket.ticketId}?secret=${encodeURIComponent(ticket.secret)}`);
      const payload = await state.json();
      if (payload.trusted) {
        statusEl.textContent = "This phone is trusted. Keep the app open to approve later devices.";
        return;
      }
      window.setTimeout(() => void poll(), 1500);
    };
    void poll();
  } catch (error) {
    statusEl.textContent = error instanceof Error ? error.message : "Pairing failed.";
  }
});
