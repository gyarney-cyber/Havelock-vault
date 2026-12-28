import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { AccountForm } from "../AccountForm";
import { AccountEntry } from "../types";

const tmobile: AccountEntry = {
  id: "tmobile",
  service: "T-Mobile",
  username: "ada@gyarney.com",
  password: "stored-locally",
  url: "https://www.t-mobile.com",
  uris: ["https://account.t-mobile.com/signin/v2/"],
  notes: "",
  totpSecret: "",
  updatedAt: "2026-12-20T00:00:00.000Z"
};

describe("My account menu", () => {
  it("lists the website and the sign-in page with their icons", () => {
    const html = renderToStaticMarkup(
      <AccountForm account={tmobile} onSubmit={() => undefined} onOpen={() => undefined} />
    );
    expect(html).toContain("My account");
    expect(html).toContain("T-Mobile · www.t-mobile.com");
    expect(html).toContain("Sign in · account.t-mobile.com");
    expect(html).toContain("https://www.t-mobile.com/favicon.ico");
    expect(html).toContain("https://account.t-mobile.com/favicon.ico");
    expect(html).toContain("selected");
    expect(html).toContain("value=\"https://account.t-mobile.com/signin/v2/\"");
  });
});
