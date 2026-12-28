import { describe, expect, it } from "vitest";

import { accountMatchesHost } from "./loginCapture";

describe("current host matching", () => {
  const saved = { service: "Example", url: "https://example.com", uris: [] as string[] };

  it("matches the saved host and its www form", () => {
    expect(accountMatchesHost(saved, "example.com")).toBe(true);
    expect(accountMatchesHost(saved, "www.example.com")).toBe(true);
  });

  it("does not treat a child host as the saved origin", () => {
    expect(accountMatchesHost(saved, "login.example.com")).toBe(false);
  });

  it("does not match an unrelated lookalike host", () => {
    expect(accountMatchesHost(saved, "example.com.evil.test")).toBe(false);
    expect(accountMatchesHost(saved, "notexample.com")).toBe(false);
  });
});
