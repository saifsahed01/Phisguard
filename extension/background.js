const API_URL = "http://127.0.0.1:8000/v1/scan";
const CACHE_VERSION = "v0.1.1";
const CACHE_TTL_MS = 5 * 60 * 1000;
const TIMEOUT_MS = 800;

const cache = new Map();

function setBadge(tabId, verdict) {
  const map = {
    safe: { text: "OK", color: "#15803d" },
    suspicious: { text: "!", color: "#ca8a04" },
    blocked: { text: "X", color: "#dc2626" },
    error: { text: "?", color: "#6b7280" }
  };
  const cfg = map[verdict] || map.error;
  chrome.action.setBadgeText({ tabId, text: cfg.text });
  chrome.action.setBadgeBackgroundColor({ tabId, color: cfg.color });
}

async function scanUrl(url) {
  const now = Date.now();
  const cacheKey = `${CACHE_VERSION}:${url}`;
  const cached = cache.get(cacheKey);
  if (cached && now - cached.ts < CACHE_TTL_MS) {
    return cached.data;
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);

  try {
    const res = await fetch(API_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
      signal: controller.signal
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    cache.set(cacheKey, { ts: now, data });
    return data;
  } catch (err) {
    return {
      url,
      verdict: "error",
      risk_score: 0,
      reasons: [`fail_open: ${err.name}`],
      model_version: "client-fallback",
      latency_ms: 0
    };
  } finally {
    clearTimeout(timer);
  }
}

async function handleNavigation(tabId, url, frameId) {
  if (frameId !== 0) return;
  if (!/^https?:\/\//i.test(url)) return;

  const result = await scanUrl(url);
  await chrome.storage.session.set({ [`tab_${tabId}`]: { url, result } });
  setBadge(tabId, result.verdict);
}

chrome.webNavigation.onCommitted.addListener((details) => {
  handleNavigation(details.tabId, details.url, details.frameId);
});

chrome.webNavigation.onErrorOccurred.addListener((details) => {
  handleNavigation(details.tabId, details.url, details.frameId);
});