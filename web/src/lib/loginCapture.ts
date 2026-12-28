import { AccountEntry } from "../types";

export const hostOf = (value: string): string => {
  const trimmed = value.trim();
  if (!trimmed) return "";
  try {
    const url = new URL(trimmed.includes("://") ? trimmed : `https://${trimmed}`);
    return url.hostname.replace(/^www\./, "").toLowerCase();
  } catch {
    return "";
  }
};

export const accountMatchesHost = (account: Pick<AccountEntry, "service" | "url" | "uris">, host: string): boolean => {
  const target = hostOf(host);
  if (!target) return false;
  const names = [account.service, account.url, ...account.uris].map(hostOf).filter(Boolean);
  return names.some((name) => name === target);
};

export const upsertLogin = (
  accounts: AccountEntry[],
  login: { host: string; username: string; password: string; url: string },
  id: string,
  updatedAt: string
): AccountEntry[] => {
  const host = hostOf(login.host);
  const username = login.username.trim();
  const existing = accounts.find(
    (account) => accountMatchesHost(account, host) && account.username.trim().toLowerCase() === username.toLowerCase()
  );
  const next: AccountEntry = {
    id: existing?.id ?? id,
    service: existing?.service || host,
    username,
    password: login.password,
    url: login.url || existing?.url || (host ? `https://${host}` : ""),
    uris: existing?.uris ?? [],
    notes: existing?.notes ?? "",
    totpSecret: existing?.totpSecret ?? "",
    updatedAt
  };
  if (!existing) return [...accounts, next];
  return accounts.map((account) => (account.id === existing.id ? next : account));
};
