import { describe, expect, it } from "vitest";

import { iconHosts, openAttachedAccount, openTargets, preferredTarget } from "./accountLinks";

describe("attached account pages", () => {
  it("opens the sign-in page from a My account login", () => {
    const targets = openTargets("www.t-mobile.com", ["https://account.t-mobile.com/signin/v2/"], "T-Mobile");
    expect(targets.map((target) => target.label)).toEqual(["T-Mobile", "Sign in"]);
    expect(preferredTarget(targets)?.url).toBe("https://account.t-mobile.com/signin/v2/");
    expect(iconHosts("www.t-mobile.com", ["https://account.t-mobile.com/signin/v2/"])).toEqual([
      "www.t-mobile.com",
      "account.t-mobile.com"
    ]);
  });

  it("keeps the product site and drops a non-web address", () => {
    const targets = openTargets("gyarney.com", ["app://havelock", "https://havelock.com"], "HAVELOCK");
    expect(targets.map((target) => target.host)).toEqual(["gyarney.com", "havelock.com"]);
    expect(openAttachedAccount("app://havelock")).toBe(false);
  });
});
