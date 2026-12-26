const LIVE_API_BASE = "https://ai-soc-platform-0w25.onrender.com";
const LOCAL_API_BASE = "http://127.0.0.1:8000";
const DEFAULT_API_BASE = LIVE_API_BASE;
const ENTERPRISE_ROLES = new Set(["SUPER_ADMIN", "ORGANIZATION_ADMIN", "SECURITY_ANALYST"]);

const tabLastUrl = new Map();
const tabLastResult = new Map();

function normalizeApiBase(raw) {
  let val = String(raw || "").trim();
  if (!val) return DEFAULT_API_BASE;
  if (!/^https?:\/\//i.test(val)) {
    val = /^(localhost|127\.0\.0\.1)/i.test(val) ? `http://${val}` : `https://${val}`;
  }
  try {
    return new URL(val).origin;
  } catch {
    return DEFAULT_API_BASE;
  }
}

function consoleUrlFor(apiBase) {
  const clean = normalizeApiBase(apiBase);
  if (clean === LOCAL_API_BASE || clean === "http://localhost:8000") {
    return "http://localhost:5173/enterprise/incidents";
  }
  return `${clean}/enterprise/incidents`;
}

function isOwnAppUrl(url, apiBase) {
  try {
    const targetOrigin = new URL(url).origin;
    const baseOrigin = normalizeApiBase(apiBase);
    return (
      targetOrigin === baseOrigin ||
      targetOrigin === "http://localhost:5173" ||
      targetOrigin === "http://127.0.0.1:5173" ||
      targetOrigin === LOCAL_API_BASE ||
      targetOrigin === "http://localhost:8000"
    );
  } catch {
    return false;
  }
}

async function getAuthState() {
  const data = await chrome.storage.local.get(["aisoc_token", "aisoc_user", "aisoc_api_base"]);
  return {
    token: data.aisoc_token || null,
    user: data.aisoc_user || null,
    apiBase: normalizeApiBase(data.aisoc_api_base || DEFAULT_API_BASE),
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

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 25000);
  let resp;
  try {
    resp = await fetch(`${apiBase}${path}`, { ...options, headers, signal: controller.signal });
  } catch (err) {
    clearTimeout(timer);
    if (err?.name === "AbortError") {
      throw new Error(`Request timed out (${apiBase}). Render server may be waking up—try again.`);
    }
    throw new Error(`Cannot reach AI-SOC backend (${apiBase}). Check server URL or start backend.`);
  }
  clearTimeout(timer);

  if (resp.status === 401 && path !== "/api/auth/login" && path !== "/api/auth/owner-quick-login") {
    await clearAuth();
    throw new Error("Session expired. Please sign in again.");
  }

  const contentType = resp.headers.get("content-type") || "";
  if (!resp.ok) {
    let msg = `API error (${resp.status})`;
    if (contentType.includes("application/json")) {
      try {
        const body = await resp.json();
        if (body?.detail) msg = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
      } catch {
        // ignore
      }
    }
    throw new Error(msg);
  }
  if (!contentType.includes("application/json")) {
    throw new Error(`Unexpected response from ${apiBase}. Make sure Backend URL is the base site URL.`);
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

async function ensureContentScripts(tabId, tabUrl = "") {
  if (!tabId || !/^https?:/i.test(tabUrl)) return false;
  try {
    await chrome.scripting.insertCSS({ target: { tabId }, files: ["content_overlay.css"] });
  } catch {
    // ignore CSS error
  }
  try {
    const files = tabUrl.includes("mail.google.com")
      ? ["content_overlay.js", "content_gmail.js"]
      : ["content_overlay.js"];
    await chrome.scripting.executeScript({ target: { tabId }, files });
    return true;
  } catch {
    return false;
  }
}

async function pushOverlayToTab(tabId, result) {
  try {
    let targetTab = null;
    if (!tabId) {
      const [active] = await chrome.tabs.query({ active: true, currentWindow: true });
      targetTab = active;
      tabId = active?.id;
    } else {
      try {
        targetTab = await chrome.tabs.get(tabId);
      } catch {
        // ignore
      }
    }
    if (!tabId) return false;

    try {
      await chrome.tabs.sendMessage(tabId, { type: "AISOC_SHOW_RESULT", payload: result });
      return true;
    } catch {
      // Content script missing on pre-existing tab after extension load/reload; inject & retry
      const injected = await ensureContentScripts(tabId, targetTab?.url || "");
      if (injected) {
        await chrome.tabs.sendMessage(tabId, { type: "AISOC_SHOW_RESULT", payload: result });
        return true;
      }
    }
  } catch {
    // Content script unavailable (e.g., chrome:// or chrome-error:// page)
  }
  return false;
}

async function withConsoleUrl(result) {
  const { apiBase } = await getAuthState();
  return { ...result, console_url: consoleUrlFor(apiBase) };
}

async function inspectUrl(url, notifyTabId = null, allowNotificationFallback = true) {
  const raw = await apiCall("/api/extension/inspect-url", {
    method: "POST",
    body: JSON.stringify({ url }),
  });
  const result = await withConsoleUrl(raw);
  await setLastScan(result);
  const delivered = await pushOverlayToTab(notifyTabId, result);
  if (!delivered && allowNotificationFallback && (result.detail_mode === "enterprise" || result.classification !== "SAFE")) {
    showBrowserNotification(result);
  }
  return result;
}

async function inspectGmail(payload, notifyTabId = null) {
  const raw = await apiCall("/api/extension/inspect-gmail", {
    method: "POST",
    body: JSON.stringify(payload),
  });
  const result = await withConsoleUrl(raw);
  await setLastScan(result);
  const delivered = await pushOverlayToTab(notifyTabId, result);
  if (!delivered) {
    showBrowserNotification(result);
  }
  return result;
}

async function inspectDownload(downloadItem) {
  const filename = (downloadItem.filename || downloadItem.url || "download.bin").split(/[\\/]/).pop();
  const raw = await apiCall("/api/extension/inspect-download", {
    method: "POST",
    body: JSON.stringify({
      filename,
      url: downloadItem.finalUrl || downloadItem.url || "",
      mime_type: downloadItem.mime || "",
      file_size: downloadItem.fileSize || 0,
    }),
  });
  const result = await withConsoleUrl(raw);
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

chrome.tabs.onRemoved.addListener((tabId) => {
  tabLastUrl.delete(tabId);
  tabLastResult.delete(tabId);
});

// Inspect once per navigation and push overlay once page completes
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  const candidateUrl = changeInfo.url || tab.url;
  if (!candidateUrl || !/^https?:/i.test(candidateUrl)) return;

  const { token, apiBase } = await getAuthState();
  if (isOwnAppUrl(candidateUrl, apiBase)) return;

  const isNewUrl = Boolean(changeInfo.url && tabLastUrl.get(tabId) !== changeInfo.url);
  const isLoaded = changeInfo.status === "complete";
  if (!isNewUrl && !isLoaded) return;

  tabLastUrl.set(tabId, candidateUrl);
  if (!token) return;

  try {
    const cached = tabLastResult.get(tabId);
    if (isNewUrl && !isLoaded) {
      const res = await inspectUrl(candidateUrl, null, true);
      tabLastResult.set(tabId, { url: candidateUrl, result: res });
    } else if (isLoaded) {
      let res = cached && cached.url === candidateUrl ? cached.result : null;
      if (!res) {
        res = await inspectUrl(candidateUrl, tabId, false);
        tabLastResult.set(tabId, { url: candidateUrl, result: res });
      }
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
        if (msg.apiBase) {
          await chrome.storage.local.set({ aisoc_api_base: normalizeApiBase(msg.apiBase) });
        }
        const res = await apiCall("/api/auth/login", {
          method: "POST",
          body: JSON.stringify({ email: msg.email, password: msg.password }),
        });
        await chrome.storage.local.set({
          aisoc_token: res.access_token,
          aisoc_user: res.user,
        });
        sendResponse({ ok: true, user: res.user, isEnterprise: isEnterpriseRole(res.user) });
      } else if (msg.type === "AISOC_OWNER_QUICK_LOGIN") {
        if (msg.apiBase) {
          await chrome.storage.local.set({ aisoc_api_base: normalizeApiBase(msg.apiBase) });
        }
        const res = await apiCall("/api/auth/owner-quick-login", {
          method: "POST",
          body: JSON.stringify({ role: msg.role, owner_key: msg.ownerKey }),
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
          consoleUrl: consoleUrlFor(state.apiBase),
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
      } else if (msg.type === "AISOC_EXTRACT_GMAIL_TAB") {
        const tabId = msg.tabId;
        if (!tabId) {
          sendResponse({ ok: false, error: "No active Gmail tab." });
          return;
        }
        try {
          const extResp = await chrome.tabs.sendMessage(tabId, { type: "AISOC_EXTRACT_GMAIL" });
          sendResponse({ ok: Boolean(extResp?.ok && extResp.email), email: extResp?.email || null });
        } catch {
          const injected = await ensureContentScripts(tabId, msg.tabUrl || "https://mail.google.com/");
          if (!injected) {
            sendResponse({ ok: false, error: "Refresh Gmail once and open an email thread." });
            return;
          }
          const extResp = await chrome.tabs.sendMessage(tabId, { type: "AISOC_EXTRACT_GMAIL" });
          sendResponse({ ok: Boolean(extResp?.ok && extResp.email), email: extResp?.email || null });
        }
      } else if (msg.type === "AISOC_INSPECT_DOWNLOAD") {
        const { token } = await getAuthState();
        if (!token) {
          sendResponse({ ok: false, error: "Please sign in to AI-SOC extension first." });
          return;
        }
        const res = await inspectDownload(msg.payload);
        sendResponse({ ok: true, result: res });
      } else if (msg.type === "AISOC_SET_LAST_SCAN") {
        const enriched = await withConsoleUrl(msg.result || {});
        await setLastScan(enriched);
        await pushOverlayToTab(msg.tabId || null, enriched);
        sendResponse({ ok: true, result: enriched });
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
