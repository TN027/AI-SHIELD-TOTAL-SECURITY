# AI Shield Local Web Protection — Browser Extension (MV3)

100% local, zero external APIs, zero browsing history uploaded. Compatible with **Microsoft Edge**, **Google Chrome**, and **Mozilla Firefox 115+**.

## Installing in Microsoft Edge / Google Chrome (Developer / Unpacked)
1. Open `edge://extensions` or `chrome://extensions`.
2. Enable **Developer mode**.
3. Click **Load unpacked** and select this `browser-extension` folder (`C:\Program Files\AI Shield Total Security\browser-extension`).
4. Click the toolbar icon to inspect or update your local blocked domains list.

## Installing in Mozilla Firefox (Temporary / Signed Add-on)
1. Open `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on…** and choose `manifest.json` in this folder.
*(For permanent Firefox release installation, Mozilla Add-ons signing is required.)*

## Coverage & Limitations
- Blocks main-frame navigation matching locally stored rules (`declarativeNetRequest`) and displays `blocked.html`.
- No TLS interception, no root certificate installation, and no remote URL reputation API.
- AI Shield reports **Limited Web Protection** honestly until this extension is loaded in a supported browser.
