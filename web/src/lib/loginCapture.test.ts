import { describe, expect, it } from "vitest";

import { accountMatchesHost, hostOf, upsertLogin } from "./loginCapture";

describe("login capture", () => {
  it("matches a saved site to the page host", () => {
    expect(hostOf("https://www.Example.com/login")).toBe("example.com");
    expect(accountMatchesHost({ service: "Example", url: "https://example.com", uris: [] }, "www.example.com")).toBe(true);
  });

  it("updates the same username instead of adding a second login", () => {
    const saved = upsertLogin(
      [
        {
          id: "1",
          service: "example.com",
          username: "ada@example.com",
          password: "old",
          url: "https://example.com",
          uris: [],
          notes: "",
          totpSecret: "",
          updatedAt: "2020-01-01T00:00:00.000Z"
        }
      ],
      { host: "example.com", username: "ada@example.com", password: "new", url: "https://example.com/login" },
      "2",
      "2026-01-01T00:00:00.000Z"
    );
    expect(saved).toHaveLength(1);
    expect(saved[0].password).toBe("new");
    expect(saved[0].id).toBe("1");
  });
});
