// AI Shield Cosmetic & Optional Cookie-Banner Filter (100% local — zero remote calls)
(async () => {
  try {
    const state = await chrome.storage.local.get({
      paused: false,
      allowedDomains: [],
      cosmeticEnabled: true,
      cookieBannerEnabled: false
    });
    if (state.paused || !state.cosmeticEnabled) return;
    const host = (location.hostname || "").toLowerCase();
    if ((state.allowedDomains || []).some(a => host === a || host.endsWith("." + a))) return;

    const adSelectors = [
      "ins.adsbygoogle",
      "[id^='google_ads_iframe']",
      "[id^='div-gpt-ad']",
      ".ad-banner",
      ".ad-container",
      ".sponsored-content",
      "iframe[src*='doubleclick.net']",
      "iframe[src*='googlesyndication.com']"
    ];
    const cookieSelectors = state.cookieBannerEnabled ? [
      "#onetrust-banner-sdk",
      ".cookie-consent-banner",
      "#cookiebanner",
      ".cc-window"
    ] : [];

    const all = adSelectors.concat(cookieSelectors);
    const style = document.createElement("style");
    style.id = "aishield-cosmetic-style";
    style.textContent = `${all.join(", ")} { display: none !important; visibility: hidden !important; }`;
    (document.head || document.documentElement).appendChild(style);
  } catch { }
})();
