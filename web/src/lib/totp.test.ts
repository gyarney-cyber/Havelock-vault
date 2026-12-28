import { describe, expect, it } from "vitest";

import { currentTotp, generateTotpSecret, totpMatches } from "./totp";

describe("HAVELOCK 2FA codes", () => {
  it("accepts the current code and rejects a blank one", async () => {
    const secret = generateTotpSecret();
    const code = await currentTotp(secret, 1_700_000_000_000);
    expect(await totpMatches(secret, code, 1_700_000_000_000)).toBe(true);
    expect(await totpMatches(secret, "000000", 1_700_000_000_000)).toBe(false);
  });
});
