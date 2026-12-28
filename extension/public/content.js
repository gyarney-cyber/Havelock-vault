const pageOrigin = location.origin;
const ownVault =
  pageOrigin.startsWith("http://localhost:") ||
  pageOrigin.startsWith("http://127.0.0.1:") ||
  pageOrigin.startsWith("https://localhost:") ||
  pageOrigin.startsWith("https://127.0.0.1:");

const visible = (field) =>
  field instanceof HTMLInputElement &&
  field.type !== "hidden" &&
  field.offsetParent !== null &&
  !field.disabled &&
  !field.readOnly;

const passwordField = (root) =>
  [...(root.querySelectorAll?.('input[type="password"]') || [])].find(visible);

const usernameField = (root) =>
  [...(root.querySelectorAll?.("input") || [])].find(
    (field) =>
      visible(field) &&
      (field.type === "email" ||
        field.autocomplete === "username" ||
        /user|email/i.test(field.name || field.id || ""))
  );

let seen = { username: "", password: "", url: "" };

const remember = (root) => {
  const password = passwordField(root);
  if (!password || !password.value) return;
  const username = usernameField(root.closest?.("form") || document);
  seen = {
    username: username && username.value ? username.value.trim() : "",
    password: password.value,
    url: location.href
  };
};

const popup = (text, actions) => {
  document.querySelector("[data-havelock]")?.remove();
  const host = document.createElement("div");
  host.setAttribute("data-havelock", "saved");
  const shadow = host.attachShadow({ mode: "open" });
  const style = document.createElement("style");
  style.textContent =
    ":host { all: initial; } .card { position: fixed; right: 16px; bottom: 16px; z-index: 2147483647; width: 280px; padding: 14px; border-radius: 14px; background: rgba(17,17,19,0.96); color: #fafafa; font: 13px/1.4 -apple-system, BlinkMacSystemFont, sans-serif; } button { margin-top: 8px; margin-right: 8px; border: 0; border-radius: 8px; padding: 8px 10px; background: #18181b; color: #a1a1aa; } button.primary { background: #7c6cf5; color: #fff; }";
  const card = document.createElement("div");
  card.className = "card";
  card.textContent = text;
  (actions || [{ label: "Close", primary: false, onClick: () => host.remove() }]).forEach((action) => {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = action.label;
    if (action.primary) button.className = "primary";
    button.addEventListener("click", action.onClick);
    card.append(button);
  });
  shadow.append(style, card);
  document.documentElement.append(host);
};

const offerFill = () => {
  if (ownVault || window !== window.top || !passwordField(document)) return;
  popup("Fill a HAVELOCK login on this page?", [
    {
      label: "Fill",
      primary: true,
      onClick: () => {
        chrome.runtime.sendMessage({ type: "fill", origin: pageOrigin, url: location.href }, (result) => {
          popup((result && result.message) || "Unlock HAVELOCK to fill this login.");
        });
      }
    },
    { label: "Not now", primary: false, onClick: () => document.querySelector("[data-havelock]")?.remove() }
  ]);
};

const capture = () => {
  if (ownVault || window !== window.top || !seen.password || seen.url !== location.href) return;
  chrome.runtime.sendMessage(
    { type: "known", origin: pageOrigin, username: seen.username, password: seen.password },
    (known) => {
      if (known && known.same) return;
      popup(`Save a login for ${pageOrigin} in HAVELOCK?`, [
        {
          label: "Save",
          primary: true,
          onClick: () => {
            chrome.runtime.sendMessage(
              {
                type: "save",
                origin: pageOrigin,
                username: seen.username || pageOrigin,
                password: seen.password,
                url: seen.url
              },
              (result) => {
                popup((result && result.message) || "Unlock HAVELOCK to save this login.");
              }
            );
          }
        },
        { label: "Not now", primary: false, onClick: () => document.querySelector("[data-havelock]")?.remove() }
      ]);
    }
  );
  seen = { username: "", password: "", url: "" };
};

document.addEventListener(
  "input",
  (event) => {
    if (event.target instanceof HTMLInputElement) remember(event.target.form || document);
  },
  true
);

document.addEventListener(
  "submit",
  (event) => {
    if (event.target instanceof HTMLFormElement) {
      remember(event.target);
      capture();
    }
  },
  true
);

if (!ownVault && window === window.top) {
  window.setTimeout(offerFill, 400);
}
