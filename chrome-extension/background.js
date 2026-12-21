const DEFAULT_API_BASE = "http://127.0.0.1:8000";
const ENTERPRISE_ROLES = new Set(["SUPER_ADMIN", "ORGANIZATION_ADMIN", "SECURITY_ANALYST"]);

const tabLastUrl = new Map();

async function getAuthState() {
  const data = await chrome.storage.local.get(["aisoc_token", "aisoc_user", "aisoc_api_base"]);
  return {
    token: data.aisoc_token || null,
    user: data.aisoc_user || null,
    apiBase: data.aisoc_api_base || DEFAULT_API_BASE,
  };
}

function isEnterpriseRole(user) {
  return Boolean(user && ENTERPRISE_ROLES.has(user.role));
}

async function clearAuth() {
  await chrome.storage.local.remove(["aisoc_token", "aisoc_user", "aisoc_last_scan"]);
  try {
    chrome.action.setBadgeText({ text: "" });
  } catch {
    // ignore
  }
}

async function apiCall(path, options = {}) {
  const { token, apiBase } = await getAuthState();
  const headers = new Headers(options.headers || {});
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  if (!(options.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const resp = await fetch(`${apiBase}${path}`, { ...options, headers });
  if (resp.status === 401 && path !== "/api/auth/login") {
    await clearAuth();
    throw new Error("Session expired. Please sign in again.");
  }
  if (!resp.ok) {
    let msg = `API error (${resp.status})`;
    try {
      const body = await resp.json();
      if (body?.detail) msg = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
    } catch {
      // ignore
    }
    throw new Error(msg);
  }
  return resp.json();
}

function updateActionBadge(result) {
  if (!result) return;
  const cls = (result.classification || "").toUpperCase();
  const score = String(result.risk_score_100 ?? "");
  let color = "#059669";
  if (["MALICIOUS", "PHISHING", "CRITICAL", "HIGH"].includes(cls)) {
    color = "#e11d48";
  } else if (["SUSPICIOUS", "MEDIUM"].includes(cls)) {
    color = "#d97706";
  }
  chrome.action.setBadgeText({ text: score });
  chrome.action.setBadgeBackgroundColor({ color });
}

function showBrowserNotification(result) {
  if (!result) return;
  const isEnterprise = result.detail_mode === "enterprise";
  const cls = result.classification || "INFO";
  const score = result.risk_score_100 ?? 0;

  let message = result.advisory || result.summary || `Risk Score: ${score}/100`;
  if (isEnterprise) {
    const mitre = result.mitre_attck?.technique_id ? ` | MITRE ${result.mitre_attck.technique_id}` : "";
    const rep = result.threat_intel?.highest_reputation ? ` | TI: ${result.threat_intel.highest_reputation}` : "";
    const topReason = (result.reasons || [])[0] || "";
    message = `Score ${score}/100${mitre}${rep}. ${topReason}`;
  }

  try {
    chrome.notifications.create(`aisoc-${Date.now()}`, {
      type: "basic",
      iconUrl: "icons/icon128.png",
      title: `AI-SOC [${cls}] — ${result.target || "Security Scan"}`,
      message: message.slice(0, 220),
      priority: score >= 65 ? 2 : 1,
    });
  } catch {
    // ignore notification errors
  }
}

async function setLastScan(result) {
  await chrome.storage.local.set({ aisoc_last_scan: result });
  updateActionBadge(result);
}

async function pushOverlayToTab(tabId, result) {
  try {
    if (!tabId) {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      tabId = tab?.id;
    }
    if (tabId) {
      await chrome.tabs.sendMessage(tabId, { type: "AISOC_SHOW_RESULT", payload: result });
      return true;
    }
  } catch {
    // Content script unavailable (e.g., chrome-error:// DNS failure page)
  }
  return false;
}

async function inspectUrl(url, notifyTabId = null, allowNotificationFallback = true) {
  const result = await apiCall("/api/extension/inspect-url", {
    method: "POST",
    body: JSON.stringify({ url }),
  });
  await setLastScan(result);
  const delivered = await pushOverlayToTab(notifyTabId, result);
  if (!delivered && allowNotificationFallback && (result.detail_mode === "enterprise" || result.classification !== "SAFE")) {
    showBrowserNotification(result);
  }
  return result;
}

async function inspectGmail(payload, notifyTabId = null) {
  const result = await apiCall("/api/extension/inspect-gmail", {
    method: "POST",
    body: JSON.stringify(payload),
  });
  await setLastScan(result);
  const delivered = await pushOverlayToTab(notifyTabId, result);
  if (!delivered) {
    showBrowserNotification(result);
  }
  return result;
}

async function inspectDownload(downloadItem) {
  const filename = (downloadItem.filename || downloadItem.url || "download.bin").split(/[\\/]/).pop();
  const result = await apiCall("/api/extension/inspect-download", {
    method: "POST",
    body: JSON.stringify({
      filename,
      url: downloadItem.finalUrl || downloadItem.url || "",
      mime_type: downloadItem.mime || "",
      file_size: downloadItem.fileSize || 0,
    }),
  });
  await setLastScan(result);
  const delivered = await pushOverlayToTab(null, result);
  if (!delivered) {
    showBrowserNotification(result);
  }
  return result;
}

function setupContextMenus() {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: "aisoc-scan-link",
      title: "Scan Link with AI-SOC",
      contexts: ["link"],
    });
    chrome.contextMenus.create({
      id: "aisoc-scan-page",
      title: "Scan Current Website with AI-SOC",
      contexts: ["page"],
    });
  });
}

chrome.runtime.onInstalled.addListener(setupContextMenus);
chrome.runtime.onStartup.addListener(setupContextMenus);

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  const { token } = await getAuthState();
  if (!token) return;
  const targetUrl = info.linkUrl || info.pageUrl || tab?.url;
  if (targetUrl && /^https?:/i.test(targetUrl)) {
    inspectUrl(targetUrl, tab?.id).catch(() => {});
  }
});

chrome.downloads.onCreated.addListener(async (downloadItem) => {
  const { token } = await getAuthState();
  if (!token) return;
  inspectDownload(downloadItem).catch(() => {});
});

// Inspect on navigation start (handles non-existent DNS error tabs) and show overlay once page completes
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  const candidateUrl = changeInfo.url || tab.url;
  if (!candidateUrl || !/^https?:/i.test(candidateUrl)) return;
  if (candidateUrl.startsWith("http://localhost:5173") || candidateUrl.startsWith("http://127.0.0.1:8000")) return;

  const isNewUrl = Boolean(changeInfo.url && tabLastUrl.get(tabId) !== changeInfo.url);
  const isLoaded = changeInfo.status === "complete";
  if (!isNewUrl && !isLoaded) return;

  tabLastUrl.set(tabId, candidateUrl);
  const { token } = await getAuthState();
  if (!token) return;

  try {
    if (isNewUrl && !isLoaded) {
      // Early check while loading (captures dead phishing domains before chrome-error://)
      await inspectUrl(candidateUrl, null, true);
    } else if (isLoaded) {
      const res = await inspectUrl(candidateUrl, tabId, false);
      if (res.detail_mode === "enterprise" || res.classification !== "SAFE") {
        await pushOverlayToTab(tabId, res);
      }
    }
  } catch {
    // ignore backend offline
  }
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    try {
      if (msg.type === "AISOC_LOGIN") {
        const res = await apiCall("/api/auth/login", {
          method: "POST",
          body: JSON.stringify({ email: msg.email, password: msg.password }),
        });
        await chrome.storage.local.set({
          aisoc_token: res.access_token,
          aisoc_user: res.user,
        });
        sendResponse({ ok: true, user: res.user, isEnterprise: isEnterpriseRole(res.user) });
      } else if (msg.type === "AISOC_LOGOUT") {
        await clearAuth();
        sendResponse({ ok: true });
      } else if (msg.type === "AISOC_STATE") {
        const state = await getAuthState();
        const extra = await chrome.storage.local.get(["aisoc_last_scan"]);
        sendResponse({
          ok: true,
          token: Boolean(state.token),
          user: state.user,
          isEnterprise: isEnterpriseRole(state.user),
          apiBase: state.apiBase,
          lastScan: extra.aisoc_last_scan || null,
          tabLastUrl: msg.tabId ? tabLastUrl.get(msg.tabId) || null : null,
        });
      } else if (msg.type === "AISOC_INSPECT_URL") {
        const { token } = await getAuthState();
        if (!token) {
          sendResponse({ ok: false, error: "Please sign in to AI-SOC extension first." });
          return;
        }
        const res = await inspectUrl(msg.url, sender?.tab?.id || msg.tabId || null);
        sendResponse({ ok: true, result: res });
      } else if (msg.type === "AISOC_INSPECT_GMAIL") {
        const { token } = await getAuthState();
        if (!token) {
          sendResponse({ ok: false, error: "Please sign in to AI-SOC extension first." });
          return;
        }
        const res = await inspectGmail(msg.payload, sender?.tab?.id || msg.tabId || null);
        sendResponse({ ok: true, result: res });
      } else if (msg.type === "AISOC_INSPECT_DOWNLOAD") {
        const { token } = await getAuthState();
        if (!token) {
          sendResponse({ ok: false, error: "Please sign in to AI-SOC extension first." });
          return;
        }
        const res = await inspectDownload(msg.payload);
        sendResponse({ ok: true, result: res });
      } else if (msg.type === "AISOC_ESCALATE") {
        const res = await apiCall("/api/extension/escalate", {
          method: "POST",
          body: JSON.stringify(msg.payload),
        });
        sendResponse({ ok: true, result: res });
      } else {
        sendResponse({ ok: false, error: "Unknown message type" });
      }
    } catch (err) {
      sendResponse({ ok: false, error: err?.message || "Extension error" });
    }
  })();
  return true;
});
