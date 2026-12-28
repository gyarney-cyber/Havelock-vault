/** This device is the second factor. The private key stays in the platform authenticator. */

const encode = (bytes: ArrayBuffer): string => {
  const text = btoa(String.fromCharCode(...new Uint8Array(bytes)));
  return text.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
};

const decode = (value: string): Uint8Array => {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
  return Uint8Array.from(atob(padded), (character) => character.charCodeAt(0));
};

export const deviceFactorAvailable = (): boolean =>
  typeof window !== "undefined" && "PublicKeyCredential" in window;

export const registerDeviceFactor = async (): Promise<string> => {
  const userId = crypto.getRandomValues(new Uint8Array(16));
  const credential = await navigator.credentials.create({
    publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      rp: { name: "HAVELOCK Vault" },
      user: { id: userId, name: "havelock", displayName: "HAVELOCK Vault" },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: {
        authenticatorAttachment: "platform",
        residentKey: "preferred",
        userVerification: "required"
      },
      timeout: 60_000,
      attestation: "none"
    }
  });
  if (!credential || !("rawId" in credential)) {
    throw new Error("This device did not create a HAVELOCK 2FA key.");
  }
  return encode(credential.rawId as ArrayBuffer);
};

export const confirmDeviceFactor = async (credentialId: string): Promise<void> => {
  const assertion = await navigator.credentials.get({
    publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      allowCredentials: [{ type: "public-key", id: decode(credentialId) as BufferSource }],
      userVerification: "required",
      timeout: 60_000
    }
  });
  if (!assertion) throw new Error("HAVELOCK 2FA was cancelled.");
};
