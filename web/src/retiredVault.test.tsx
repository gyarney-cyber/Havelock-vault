import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import App from "./App";

describe("retired web vault", () => {
  it("never asks for a master password", () => {
    const html = renderToStaticMarkup(<App />);
    expect(html).toContain("Open the desktop or phone app");
    expect(html.toLowerCase()).not.toContain("masterpassword");
    expect(html).not.toContain('type="password"');
    expect(html).not.toContain("Unlock");
  });
});
