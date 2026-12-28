const statusEl = document.querySelector("#status") as HTMLParagraphElement;
const pairForm = document.querySelector("#pair") as HTMLFormElement;
const form = document.querySelector("#unlock") as HTMLFormElement;
const lock = document.querySelector("#lock") as HTMLButtonElement;
const fill = document.querySelector("#fill") as HTMLButtonElement;
const pairStatus = document.querySelector("#pair-status") as HTMLButtonElement;

const show = (text: string) => {
  statusEl.textContent = text;
};

const refresh = async () => {
  const current = (await chrome.runtime.sendMessage({ type: "status" })) as {
    unlocked: boolean;
    paired: boolean;
    email: string;
    apiBase: string;
  };
  (form.elements.namedItem("apiBase") as HTMLInputElement).value = current.apiBase;
  if (current.email) (form.elements.namedItem("email") as HTMLInputElement).value = current.email;
  pairForm.hidden = current.paired;
  form.hidden = current.unlocked || !current.paired;
  lock.hidden = !current.unlocked;
  fill.hidden = !current.unlocked;
  show(
    current.unlocked
      ? `Unlocked for ${current.email}. Fill and save need a click on this page.`
      : current.paired
        ? "Paired. Unlock to fill logins. The password stays in this browser session."
        : "Pair this extension from the desktop QR, then unlock."
  );
};

pairForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const ticket = String(new FormData(pairForm).get("ticket") ?? "");
  const result = (await chrome.runtime.sendMessage({ type: "pair", ticket })) as { message: string };
  show(result.message);
});

pairStatus.addEventListener("click", async () => {
  const ticket = String(new FormData(pairForm).get("ticket") ?? "");
  const result = (await chrome.runtime.sendMessage({ type: "pair-status", ticket })) as { message: string };
  show(result.message);
  await refresh();
});

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const data = new FormData(form);
  const result = (await chrome.runtime.sendMessage({
    type: "unlock",
    email: String(data.get("email") ?? ""),
    password: String(data.get("password") ?? ""),
    apiBase: String(data.get("apiBase") ?? "")
  })) as { message: string };
  (form.elements.namedItem("password") as HTMLInputElement).value = "";
  show(result.message);
  await refresh();
});

fill.addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id || !tab.url) {
    show("Open a login page first.");
    return;
  }
  const result = (await chrome.runtime.sendMessage({ type: "fill", origin: new URL(tab.url).origin, url: tab.url })) as {
    message: string;
  };
  show(result.message);
});

lock.addEventListener("click", async () => {
  const result = (await chrome.runtime.sendMessage({ type: "lock" })) as { message: string };
  show(result.message);
  await refresh();
});

void refresh();
