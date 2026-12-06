# SmartLB Connect Browser Extension (MV3)

100% local MV3 companion for Chromium browsers (Chrome, Arc, Brave, Edge, Vivaldi), Firefox, and Safari Web Extensions.

## Features
- Live status badge showing admitted links or active Call Shield (`CS`).
- 1-click Call Shield mode switch (`Auto`, `On`, `Off`) and 1-click aggregate local Speedtest.
- Right-click any HTTPS link ("Download with SmartLB") or submit URLs directly from the popup with optional SHA-256 verification and Pause/Resume/Cancel controls.
- Optional threshold auto-interception (`>= 25 MiB` default): hands downloads to `POST /downloads` and cancels the browser's single-link copy **only after** SmartLB confirms HTTP `202 Accepted`.

## Install (Chromium: Chrome / Arc / Brave / Edge / Vivaldi)
1. Open `chrome://extensions` and turn on **Developer mode**.
2. Click **Load unpacked** and select `extensions/browser/`.

## Install (Firefox)
1. Copy `manifest.firefox.json` over `manifest.json` in a working copy of `extensions/browser/`.
2. Open `about:debugging#/runtime/this-firefox`, click **Load Temporary Add-on**, and select `manifest.json`.

## Pairing with Local SmartLB Daemon
SmartLB rejects unauthenticated requests and any browser origin not explicitly allowlisted in `~/.config/smartlb/extension-origins.json`.

1. Open the SmartLB Connect popup -> **Pairing & Browser Settings**.
2. Click **Copy cmd** and run it in Terminal:
   ```sh
   smartlbctl extension allow chrome-extension://<your-extension-id>
   ```
3. Copy your local daemon token (`cat ~/.config/smartlb/api-token`) into the token field, set your default macOS download folder (for example `/Users/you/Downloads`), and click **Save**.

## Security Guarantees
- Loopback only: `apiBase` rejects any non-loopback or non-HTTP URL.
- Strict origin isolation: SmartLB validates extension `Origin` headers against `extension-origins.json` (`0600`) and requires `Authorization: Bearer <api-token>` on every control or download call.
- Zero external servers and zero inline scripts (MV3 CSP compliant).
