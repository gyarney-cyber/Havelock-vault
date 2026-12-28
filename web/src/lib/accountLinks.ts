export type OpenTarget = {
  label: string;
  url: string;
  host: string;
  kind: "signin" | "account" | "site";
};

const SIGN_IN = ["login", "signin", "sign-in", "sign_in", "logon", "log-in"];

export const httpUrl = (value: string): string => {
  const text = value.trim();
  if (!text) return "";
  const withScheme = text.includes("://") ? text : `https://${text}`;
  try {
    const parsed = new URL(withScheme);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "";
    if (!parsed.hostname) return "";
    return parsed.toString();
  } catch {
    return "";
  }
};

export const hostFor = (value: string): string => {
  const page = httpUrl(value);
  if (!page) return "";
  return new URL(page).hostname.toLowerCase();
};

const kindFor = (page: string): OpenTarget["kind"] => {
  const parsed = new URL(page);
  const blob = `${parsed.hostname} ${parsed.pathname}`.toLowerCase();
  if (SIGN_IN.some((token) => blob.includes(token))) return "signin";
  if (blob.includes("account")) return "account";
  return "site";
};

const baseLabel = (kind: OpenTarget["kind"], service: string, host: string, primary: boolean): string => {
  if (kind === "signin") return "Sign in";
  if (kind === "account") return "My account";
  if (primary && service.trim()) return service.trim();
  return host || "Website";
};

export const splitUris = (value: string): string[] =>
  value
    .split(/[\n,]/)
    .map((part) => part.trim())
    .filter(Boolean);

export const openTargets = (url: string, uris: string[], service = ""): OpenTarget[] => {
  const pages: string[] = [];
  const primary = httpUrl(url);
  if (primary) pages.push(primary);
  uris.forEach((uri) => {
    const page = httpUrl(uri);
    if (page && !pages.includes(page)) pages.push(page);
  });

  const bases = pages.map((page, index) =>
    baseLabel(kindFor(page), service, hostFor(page), index === 0)
  );
  const counts = new Map<string, number>();
  bases.forEach((base) => counts.set(base, (counts.get(base) ?? 0) + 1));
  const seen = new Map<string, number>();

  return pages.map((page, index) => {
    const base = bases[index];
    const host = hostFor(page);
    seen.set(base, (seen.get(base) ?? 0) + 1);
    const label = (counts.get(base) ?? 1) === 1 ? base : `${base} (${host})`;
    return { label, url: page, host, kind: kindFor(page) };
  });
};

export const preferredTarget = (targets: OpenTarget[]): OpenTarget | null => {
  for (const kind of ["signin", "account", "site"] as const) {
    const match = targets.find((target) => target.kind === kind);
    if (match) return match;
  }
  return null;
};

export const iconSources = (url: string): string[] => {
  const host = hostFor(url);
  if (!host) return [];
  return [
    `https://${host}/favicon.ico`,
    `https://${host}/apple-touch-icon.png`,
    `https://${host}/apple-touch-icon-precomposed.png`
  ];
};

export const iconHosts = (url: string, uris: string[]): string[] => {
  const hosts: string[] = [];
  openTargets(url, uris).forEach((target) => {
    if (!hosts.includes(target.host)) hosts.push(target.host);
  });
  return hosts;
};

export const openAttachedAccount = (url: string): boolean => {
  const page = httpUrl(url);
  if (!page) return false;
  window.open(page, "_blank", "noopener,noreferrer");
  return true;
};
