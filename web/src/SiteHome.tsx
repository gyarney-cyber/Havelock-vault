const DOWNLOAD_URL = "https://gethavelock.com";

const MAC_DOWNLOAD = "/downloads/HAVELOCK-Vault-mac.zip";

export const isPublicSite = (): boolean => {
  if (typeof window === "undefined") return false;
  const host = window.location.hostname.toLowerCase();
  return (
    host === "gethavelock.com" ||
    host === "www.gethavelock.com" ||
    new URLSearchParams(window.location.search).has("site")
  );
};

export function SiteHome() {
  const mac = /Mac/i.test(navigator.platform) || /Mac/i.test(navigator.userAgent);
  return (
    <section className="site">
      <div className="intro">
        <p className="eyebrow">gethavelock.com</p>
        <h1>Download HAVELOCK Vault.</h1>
        <p className="lede">
          The desktop app runs on Mac, Linux, and Windows. Download it here, then create a vault on this computer.
          The master password stays on the device. This website does not unlock a vault.
        </p>
      </div>
      <div className="download-row">
        <a className="download" href={MAC_DOWNLOAD}>
          <strong>Mac</strong>
          <span>Download HAVELOCK Vault.app</span>
        </a>
        <article className={mac ? "download quiet" : "download"}>
          <strong>Linux and Windows</strong>
          <span>Use the setup steps below. Packaged installers ship from this site when they are ready.</span>
        </article>
      </div>
      <ol className="setup">
        <li>
          <strong>Install the desktop app.</strong>
          <span>
            On a Mac, open the zip and move HAVELOCK Vault into Applications. The first time, Control-click the app and choose Open.
          </span>
        </li>
        <li>
          <strong>Create the vault.</strong>
          <span>Open HAVELOCK Vault, choose an email, and set a master password of at least 12 characters. Save the recovery codes offline.</span>
        </li>
        <li>
          <strong>Add and remove logins.</strong>
          <span>Use New and Save to add a password. Select a saved login and choose Delete to remove it. Both stay encrypted on this device.</span>
        </li>
        <li>
          <strong>Use the phone or extension.</strong>
          <span>Pair a phone or the browser extension from the desktop. {DOWNLOAD_URL} does not ask for the master password.</span>
        </li>
      </ol>
    </section>
  );
}
