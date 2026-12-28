# Havelock Vault logos and UI — entire project

This project’s pages, files, and uploads as this browser tab had them at export.
Anything left out is listed below.

## Contents

### First look

- `Main.dc.html` — Logo concepts
- `Desktop.dc.html` — Desktop vault and sharing
- `Approve.dc.html` — Phone approval
- `Phone.dc.html` — Phone vault
- `Extension.dc.html` — Browser extension

### Handshake UI

- `Setup.dc.html` — 1. First-time setup
- `Home.dc.html` — 2. Passwords and sharing
- `Mobile.dc.html` — 3. Phone app

### Icon kit (`havelock-vault-icons/`)

Run `bash scripts/sync_brand_assets.sh` from the password-manager repo to copy these
icons into desktop assets, iOS, web PWA, and the browser extension.

### Other files

- `canvas.json` — the canvas: its pages, where each artboard sits, its notes and shapes
- `_runtime/` — what runs the pages in a browser; not part of the design

## Viewing

To view a page, start a local web server in this folder (for example `python3 -I -m http.server`), then open an artboard’s `.dc.html` file through it. Opening the file directly may not work, because some browsers block its scripts.

## Left out of this export

The export never includes hidden files (files whose names start with a dot) or
files the editor keeps for its own use.
