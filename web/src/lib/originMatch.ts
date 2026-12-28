import { AccountEntry } from "../types";

export const originOf = (value: string): string => {
  const trimmed = value.trim();
  if (!trimmed) return "";
  try {
    const url = new URL(trimmed.includes("://") ? trimmed : `https://${trimmed}`);
    if (url.protocol !== "http:" && url.protocol !== "https:") return "";
    return url.origin.toLowerCase();
  } catch {
    return "";
  }
};

export const accountMatchesOrigin = (
  account: Pick<AccountEntry, "url" | "uris">,
  pageUrl: string
): boolean => {
  const target = originOf(pageUrl);
  if (!target) return false;
  return [account.url, ...account.uris].map(originOf).some((origin) => origin === target);
};
