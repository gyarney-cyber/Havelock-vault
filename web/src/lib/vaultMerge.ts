import { AccountEntry, VaultData } from "../types";

const loginKey = (account: Pick<AccountEntry, "service" | "username">): string =>
  `${account.service.trim().toLowerCase()}\n${account.username.trim().toLowerCase()}`;

const stamp = (value: string): number => {
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? 0 : parsed;
};

export const mergeAccounts = (local: AccountEntry[], remote: AccountEntry[]): AccountEntry[] => {
  const chosen = new Map<string, AccountEntry>();
  const order: string[] = [];
  [...remote, ...local].forEach((account) => {
    const login = loginKey(account);
    const existingKey = [...chosen.entries()].find(([, saved]) => saved.id === account.id || loginKey(saved) === login)?.[0];
    const key = existingKey ?? account.id;
    const current = chosen.get(key);
    if (!current) {
      order.push(key);
      chosen.set(key, account);
      return;
    }
    if (stamp(account.updatedAt) >= stamp(current.updatedAt)) chosen.set(key, account);
  });
  return order.map((key) => chosen.get(key)).filter((account): account is AccountEntry => Boolean(account));
};

export const mergeVaults = (local: VaultData, remote: VaultData): VaultData => ({
  ...remote,
  ...local,
  version: 1,
  accounts: mergeAccounts(local.accounts, remote.accounts),
  totpSecret: local.totpSecret || remote.totpSecret,
  unlockCredentialId: local.unlockCredentialId || remote.unlockCredentialId
});
