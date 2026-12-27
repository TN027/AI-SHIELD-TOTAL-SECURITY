// AI Shield Ad Blocker & Anti-Phishing Background Service Worker (100% Local, Zero External APIs)
const BASELINE_ADS = [
  "doubleclick.net", "googlesyndication.com", "googleadservices.com",
  "adnxs.com", "adsrvr.org", "criteo.com", "taboola.com", "outbrain.com", "popads.net"
];
const BASELINE_TRACKERS = [
  "google-analytics.com", "scorecardresearch.com", "hotjar.com", "mixpanel.com", "quantserve.com"
];

async function syncDynamicRules() {
  const data = await chrome.storage.local.get({
    paused: false,
    adBlockingEnabled: true,
    trackerBlockingEnabled: true,
    blockedDomains: [],
    allowedDomains: [],
    phishingDomains: ["malware-test.aishield.invalid"]
  });

  const existing = await chrome.declarativeNetRequest.getDynamicRules();
  const removeRuleIds = existing.map(r => r.id);
  const addRules = [];
  if (data.paused) {
    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules: [] });
    return;
  }

  const allowed = new Set((data.allowedDomains || []).map(d => d.trim().toLowerCase()).filter(Boolean));
  const excludedDomains = [...allowed];
  let id = 1000;

  const pushDomain = (domain, category, reason, redirectPage) => {
    const clean = domain.trim().toLowerCase();
    if (!clean || allowed.has(clean) || id >= 29500) return;
    const action = redirectPage
      ? {
          type: "redirect",
          redirect: {
            extensionPath: `/blocked.html?domain=${encodeURIComponent(clean)}&cat=${encodeURIComponent(category)}&reason=${encodeURIComponent(reason)}`
          }
        }
      : { type: "block" };
    addRules.push({
      id: id++,
      priority: redirectPage ? 20 : 10,
      action,
      condition: {
        urlFilter: `||${clean}^`,
        excludedInitiatorDomains: excludedDomains.length ? excludedDomains : undefined,
        resourceTypes: redirectPage ? ["main_frame"] : ["script", "image", "sub_frame", "xmlhttprequest", "ping", "media"]
      }
    });
  };

  if (data.adBlockingEnabled) {
    for (const d of BASELINE_ADS) pushDomain(d, "Advertisement", "Matched AI Shield baseline ad list", false);
    for (const d of (data.blockedDomains || [])) pushDomain(d, "Custom / Parental Block", "Matched local blocklist", true);
  }
  if (data.trackerBlockingEnabled) {
    for (const d of BASELINE_TRACKERS) pushDomain(d, "Advertising Tracker", "Matched AI Shield baseline tracker list", false);
  }
  for (const d of (data.phishingDomains || [])) {
    pushDomain(d, "Phishing / Malicious", "Confirmed local phishing/malware blocklist match", true);
  }

  await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules });
}

chrome.runtime.onInstalled.addListener(() => { syncDynamicRules(); });
chrome.runtime.onStartup.addListener(() => { syncDynamicRules(); });
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local") syncDynamicRules();
});

// Record actual rule match events when supported by browser API (developer/unpacked Chromium)
if (chrome.declarativeNetRequest.onRuleMatchedDebug) {
  chrome.declarativeNetRequest.onRuleMatchedDebug.addListener(async info => {
    const key = info.rule.ruleId >= 2000 ? "maliciousCount" : "blockedCount";
    const cur = await chrome.storage.local.get({ blockedCount: 0, maliciousCount: 0 });
    await chrome.storage.local.set({ [key]: (cur[key] || 0) + 1 });
  });
}
