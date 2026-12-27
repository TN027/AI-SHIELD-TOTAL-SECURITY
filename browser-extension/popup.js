const els = {
  bCount: document.getElementById("bCount"),
  mCount: document.getElementById("mCount"),
  pause: document.getElementById("pauseChk"),
  ad: document.getElementById("adChk"),
  trk: document.getElementById("trkChk"),
  cos: document.getElementById("cosChk"),
  cookie: document.getElementById("cookieChk"),
  domains: document.getElementById("domains"),
  msg: document.getElementById("msg")
};

chrome.storage.local.get({
  paused: false, adBlockingEnabled: true, trackerBlockingEnabled: true,
  cosmeticEnabled: true, cookieBannerEnabled: false, blockedDomains: [],
  allowedDomains: [], blockedCount: 0, maliciousCount: 0
}, data => {
  els.bCount.textContent = data.blockedCount || 0;
  els.mCount.textContent = data.maliciousCount || 0;
  els.pause.checked = !!data.paused;
  els.ad.checked = data.adBlockingEnabled !== false;
  els.trk.checked = data.trackerBlockingEnabled !== false;
  els.cos.checked = data.cosmeticEnabled !== false;
  els.cookie.checked = !!data.cookieBannerEnabled;
  els.domains.value = (data.blockedDomains || []).join("\n");
});

document.getElementById("save").addEventListener("click", () => {
  const blockedDomains = els.domains.value.split(/\r?\n/).map(s => s.trim().toLowerCase()).filter(Boolean);
  chrome.storage.local.set({
    paused: els.pause.checked,
    adBlockingEnabled: els.ad.checked,
    trackerBlockingEnabled: els.trk.checked,
    cosmeticEnabled: els.cos.checked,
    cookieBannerEnabled: els.cookie.checked,
    blockedDomains
  }, () => { els.msg.textContent = `Saved (${blockedDomains.length} custom domain(s)).`; });
});

document.getElementById("allowSite").addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.url) return;
  try {
    const host = new URL(tab.url).hostname.toLowerCase();
    chrome.storage.local.get({ allowedDomains: [] }, data => {
      const set = new Set(data.allowedDomains || []);
      set.add(host);
      chrome.storage.local.set({ allowedDomains: [...set] }, () => {
        els.msg.textContent = `Allowlisted ${host}. Reload tab to apply.`;
      });
    });
  } catch { }
});
