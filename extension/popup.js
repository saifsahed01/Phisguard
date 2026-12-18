chrome.tabs.query({ active: true, currentWindow: true }, async (tabs) => {
  const tab = tabs[0];
  if (!tab) return;

  const key = `tab_${tab.id}`;
  const stored = await chrome.storage.session.get(key);
  const entry = stored[key];

  const verdictEl = document.getElementById("verdict");
  const urlEl = document.getElementById("url");
  const metaEl = document.getElementById("meta");
  const reasonsEl = document.getElementById("reasons");

  if (!entry) {
    verdictEl.textContent = "No scan yet";
    urlEl.textContent = tab.url || "";
    return;
  }

  const { url, result } = entry;
  verdictEl.textContent = `${result.verdict} (${result.risk_score})`;
  urlEl.textContent = url;
  metaEl.textContent = `${result.model_version} · ${result.latency_ms} ms`;

  reasonsEl.innerHTML = "";
  for (const r of result.reasons || []) {
    const li = document.createElement("li");
    li.textContent = r;
    reasonsEl.appendChild(li);
  }
});