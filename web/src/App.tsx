import { useState } from "react";

import { SiteHome, isPublicSite } from "./SiteHome";
import { clearLocalEnvelope } from "./lib/localVaultStore";

export default function App() {
  const [cleared, setCleared] = useState(false);
  const publicSite = isPublicSite();

  return (
    <main className="app-shell">
      <header className="topbar">
        <div className="brand">
          <span className="mark" aria-hidden="true" />
          <span>HAVELOCK</span>
        </div>
        <p className="top-meta">Open the desktop or phone app</p>
      </header>

      {publicSite ? (
        <SiteHome />
      ) : (
        <section className="stage">
          <div className="intro">
            <p className="eyebrow">Web vault retired</p>
            <h1>Open the desktop or phone app.</h1>
            <p className="lede">
              This page no longer asks for a master password and it does not decrypt a vault.
              Install HAVELOCK Vault on the computer, or open the phone vault, then unlock there
              with the email and master password. Existing web vaults migrate on that client.
            </p>
            <ol className="setup">
              <li>
                <strong>Desktop.</strong>
                <span>Open HAVELOCK Vault, unlock with the master password, and sync.</span>
              </li>
              <li>
                <strong>Phone.</strong>
                <span>Pair the phone, then unlock the mobile vault. The server still stores ciphertext only.</span>
              </li>
              <li>
                <strong>Browser fill.</strong>
                <span>Use the HAVELOCK extension after pairing. It fills only after a click.</span>
              </li>
            </ol>
            <p className="hint">
              <a href="/privacy.html">Privacy</a>
              {" · "}
              <a href="/terms.html">Terms</a>
            </p>
            <button
              type="button"
              className="secondary"
              onClick={() => {
                void clearLocalEnvelope().then(() => setCleared(true));
              }}
            >
              Clear local encrypted cache
            </button>
            {cleared && <p className="hint">The local encrypted cache was cleared. Nothing was decrypted.</p>}
          </div>
        </section>
      )}
    </main>
  );
}
