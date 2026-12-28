import { VaultEnvelope } from "../types";
import { signedHeaders } from "./deviceAuth";

const privateHost = (host: string): boolean =>
  host === "localhost" ||
  host === "127.0.0.1" ||
  host === "::1" ||
  host === "[::1]" ||
  /^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host) ||
  /^192\.168\.\d{1,3}\.\d{1,3}$/.test(host) ||
  /^172\.(1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}$/.test(host);

export const apiBaseUrl = (
  locationLike: { hostname: string; protocol: string } = window.location
): string => {
  const configured = import.meta.env.VITE_HAVELOCK_API_URL as string | undefined;
  if (configured) return configured.replace(/\/$/, "");
  if (privateHost(locationLike.hostname)) {
    const secure = locationLike.protocol === "https:";
    const protocol = secure ? "https:" : "http:";
    const port = secure ? "8443" : "8000";
    return `${protocol}//${locationLike.hostname}:${port}`;
  }
  return "http://localhost:8000";
};

const readError = async (response: Response, fallback: string): Promise<string> => {
  try {
    const body = (await response.json()) as { detail?: string };
    if (body.detail) return body.detail;
  } catch {
    // The status line is enough when the body is not JSON.
  }
  return fallback;
};

export const pullRemoteEnvelope = async (userId: string): Promise<VaultEnvelope | null> => {
  const path = `/vaults/${userId}`;
  const response = await fetch(`${apiBaseUrl()}${path}`, {
    headers: await signedHeaders(apiBaseUrl(), userId, "GET", path)
  });
  if (response.status === 404) return null;
  if (!response.ok) {
    throw new Error(await readError(response, "Could not load encrypted vault from sync service."));
  }
  return response.json();
};

export type SessionCommand = {
  revision: number;
  action: "lock" | "close" | null;
  updatedAt: number;
};

export const fetchSessionCommand = async (userId: string): Promise<SessionCommand | null> => {
  const path = `/session/${userId}`;
  const response = await fetch(`${apiBaseUrl()}${path}`, {
    headers: await signedHeaders(apiBaseUrl(), userId, "GET", path)
  });
  if (!response.ok) return null;
  return response.json();
};

export const publishSessionCommand = async (
  userId: string,
  action: "lock" | "close"
): Promise<SessionCommand | null> => {
  const path = `/session/${userId}`;
  const body = JSON.stringify({ action });
  const response = await fetch(`${apiBaseUrl()}${path}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...(await signedHeaders(apiBaseUrl(), userId, "POST", path, body))
    },
    body,
    keepalive: true
  });
  if (!response.ok) return null;
  return response.json();
};

export const pushRemoteEnvelope = async (envelope: VaultEnvelope): Promise<VaultEnvelope> => {
  const path = `/vaults/${envelope.userId}`;
  const body = JSON.stringify(envelope);
  const response = await fetch(`${apiBaseUrl()}${path}`, {
    method: "PUT",
    headers: {
      "Content-Type": "application/json",
      ...(await signedHeaders(apiBaseUrl(), envelope.userId, "PUT", path, body))
    },
    body
  });

  if (!response.ok) {
    throw new Error(await readError(response, "Could not sync encrypted vault."));
  }
  return response.json();
};
