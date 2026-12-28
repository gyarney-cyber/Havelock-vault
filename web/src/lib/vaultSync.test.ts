import { describe, expect, it } from "vitest";

import { apiBaseUrl } from "./syncClient";
import { mergeAccounts } from "./vaultMerge";
import type { AccountEntry } from "../types";

const account = (id: string, password: string, updatedAt: string): AccountEntry => ({
  id,
  service: "T-Mobile",
  username: "ada@gyarney.com",
  password,
  url: "https://www.t-mobile.com",
  uris: [],
  notes: "",
  totpSecret: "",
  updatedAt
});

describe("shared vault", () => {
  it("keeps the newer login when the phone and the browser both saved it", () => {
    const merged = mergeAccounts(
      [account("browser", "old", "2026-12-20T00:00:00.000Z")],
      [account("phone", "new", "2026-12-21T00:00:00.000Z")]
    );
    expect(merged).toHaveLength(1);
    expect(merged[0].password).toBe("new");
  });

  it("points a phone on this Wi-Fi at the sync service on the same computer", () => {
    expect(apiBaseUrl({ hostname: "10.0.0.174", protocol: "http:" })).toBe("http://10.0.0.174:8000");
    expect(apiBaseUrl({ hostname: "10.0.0.174", protocol: "https:" })).toBe("https://10.0.0.174:8443");
    expect(apiBaseUrl({ hostname: "localhost", protocol: "http:" })).toBe("http://localhost:8000");
  });
});
