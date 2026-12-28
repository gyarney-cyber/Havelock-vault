import { describe, expect, it } from "vitest";

import { mergeAccounts } from "./vaultMerge";
import type { AccountEntry } from "../types";

const account = (id: string, password: string, updatedAt: string): AccountEntry => ({
  id,
  service: "Mail",
  username: "ada@example.com",
  password,
  url: "https://mail.example.com",
  uris: [],
  notes: "",
  totpSecret: "",
  updatedAt
});

describe("current merge", () => {
  it("keeps the newer password when both sides still have the login", () => {
    const merged = mergeAccounts(
      [account("a", "old-password", "2026-12-20T00:00:00.000Z")],
      [account("a", "new-password", "2026-12-21T00:00:00.000Z")]
    );
    expect(merged).toHaveLength(1);
    expect(merged[0].password).toBe("new-password");
  });

  it("currently restores a login that one side deleted", () => {
    const merged = mergeAccounts([], [account("a", "stored-locally", "2026-12-20T00:00:00.000Z")]);
    expect(merged).toHaveLength(1);
    expect(merged[0].password).toBe("stored-locally");
  });
});
