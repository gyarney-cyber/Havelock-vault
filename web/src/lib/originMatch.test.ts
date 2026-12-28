import { describe, expect, it } from "vitest";

import { accountMatchesOrigin, originOf } from "./originMatch";

const account = { url: "https://example.com/login", uris: ["https://example.com/signin"] };

describe("origin matching", () => {
  it("matches the same scheme, host, and port", () => {
    expect(originOf("https://example.com/login")).toBe("https://example.com");
    expect(accountMatchesOrigin(account, "https://example.com/other")).toBe(true);
  });

  it("rejects lookalike hosts, www drift, scheme changes, and port changes", () => {
    expect(accountMatchesOrigin(account, "https://example.com.evil.test/login")).toBe(false);
    expect(accountMatchesOrigin(account, "https://www.example.com/login")).toBe(false);
    expect(accountMatchesOrigin(account, "http://example.com/login")).toBe(false);
    expect(accountMatchesOrigin(account, "https://example.com:8443/login")).toBe(false);
  });
});
