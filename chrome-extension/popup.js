const LIVE_API_BASE = "https://ai-soc-platform-0w25.onrender.com";
const LOCAL_API_BASE = "http://127.0.0.1:8000";
const API_BASE = LIVE_API_BASE;

let currentConsoleUrl = `${LIVE_API_BASE}/enterprise/incidents`;
let selectedQuickRole = null;

const authView = document.getElementById("auth-view");
const mainView = document.getElementById("main-view");
const rolePill = document.getElementById("role-pill");
const authError = document.getElementById("auth-error");
const userNameEl = document.getElementById("user-name");
const modeCaptionEl = document.getElementById("mode-caption");
const scanStatus = document.getElementById("scan-status");
const resultBox = document.getElementById("result-box");

function normalizeApiBase(raw) {
  let val = String(raw || "").trim();
  if (!val) return API_BASE;
  if (!/^https?:\/\//i.test(val)) {
    val = /^(localhost|127\.0\.0\.1)/i.test(val) ? `http://${val}` : `https://${val}`;
  }
  try {
    return new URL(val).origin;
  } catch {
    return API_BASE;
  }
}

function sendBgMessage(payload) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(payload, (resp) => {
      if (chrome.runtime.lastError) {
        resolve({ ok: false, error: chrome.runtime.lastError.message });
      } else {
        resolve(resp || { ok: false, error: "No response from extension service worker" });
      }
    });
  });
}

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function badgeCls(classification) {
  const c = (classification || "").toUpperCase();
  if (["MALICIOUS", "PHISHING", "CRITICAL", "HIGH"].includes(c)) return "badge-danger";
  if (["SUSPICIOUS", "MEDIUM"].includes(c)) return "badge-warn";
  return "badge-safe";
}

function renderResult(data) {
  if (!data) {
    resultBox.classList.add("hidden");
    return;
  }
  resultBox.classList.remove("hidden");

  if (data.detail_mode !== "enterprise") {
    resultBox.classList.remove("enterprise");
    resultBox.innerHTML = `
      <div class="res-header">
        <span class="badge ${badgeCls(data.classification)}">${esc(data.classification)}</span>
        <span class="mono">Risk ${esc(data.risk_score_100)} / 100</span>
      </div>
      <div class="mono" style="margin-bottom:6px;">${esc(data.target)}</div>
      <div>${esc(data.advisory || data.summary)}</div>
    `;
    return;
  }

  resultBox.classList.add("enterprise");
  const reasonsHtml = (data.reasons || []).map((r) => `<li>${esc(r)}</li>`).join("");
  const mitre = data.mitre_attck || {};
  const ti = data.threat_intel || {};
  const dom = ti.domain_info || (ti.domains && ti.domains[0]) || null;
  const socConsoleUrl = data.console_url || currentConsoleUrl;

  resultBox.innerHTML = `
    <div class="res-header">
      <span class="badge ${badgeCls(data.classification)}">${esc(data.classification)} • ENTERPRISE</span>
      <span class="mono">Risk ${esc(data.risk_score_100)}/100 ${data.confidence_pct ? `(${esc(data.confidence_pct)}%)` : ""}</span>
    </div>
    <div class="mono" style="margin-bottom:6px;">Target: ${esc(data.target)}</div>
    ${data.advisory ? `<div style="margin-bottom:6px;">${esc(data.advisory)}</div>` : ""}
    ${reasonsHtml ? `<div class="detail-block"><div class="detail-title">AI Detection Signals</div><ul class="reasons">${reasonsHtml}</ul></div>` : ""}
    ${mitre.technique_id ? `<div class="detail-block"><div class="detail-title">MITRE ATT&amp;CK</div><div>${esc(mitre.tactic_id)} ${esc(mitre.tactic)} &rarr; ${esc(mitre.technique_id)} ${esc(mitre.technique)}</div></div>` : ""}
    ${ti.highest_reputation || dom ? `<div class="detail-block"><div class="detail-title">Threat Intelligence</div><div>Reputation: <strong>${esc(ti.highest_reputation || dom?.reputation || "neutral")}</strong></div>${dom?.whois ? `<div class="mono">Domain: ${esc(dom.indicator)} • Age ~${esc(dom.whois.estimated_age_days)}d</div>` : ""}</div>` : ""}
    ${data.hashes?.sha256 ? `<div class="detail-block"><div class="detail-title">Static Malware Telemetry</div><div>Type: ${esc(data.detected_type || data.extension)} • Entropy: ${esc(data.entropy)} • YARA: ${(data.yara_matches || []).length}</div><div class="mono">SHA256: ${esc(data.hashes.sha256)}</div></div>` : ""}
    <div class="row-gap" style="margin-top:8px;">
      <button id="popup-escalate-btn" class="btn btn-primary" style="flex:1;">Escalate to SOC</button>
      <a class="btn btn-secondary" style="flex:1;text-align:center;text-decoration:none;" href="${esc(socConsoleUrl)}" target="_blank" rel="noopener">SOC Console</a>
    </div>
  `;

  document.getElementById("popup-escalate-btn")?.addEventListener("click", async () => {
    scanStatus.textContent = "Escalating to Enterprise SOC...";
    const resp = await sendBgMessage({
      type: "AISOC_ESCALATE",
      payload: {
        target_type: data.target_type || "website",
        target: data.target || "",
        severity: data.risk_score_100 >= 80 ? "CRITICAL" : "HIGH",
        summary: (data.reasons || []).slice(0, 2).join("; "),
      },
    });
    if (resp?.ok) {
      scanStatus.textContent = `Escalated Alert #${resp.result.alert_id} -> Incidents: ${(resp.result.correlated_incidents || []).join(", ") || "Queued"}`;
    } else {
      scanStatus.textContent = `Error: ${resp?.error || "Failed"}`;
    }
  });
}

async function syncState() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const state = await sendBgMessage({ type: "AISOC_STATE", tabId: tab?.id });
  const apiInput = document.getElementById("api-base-input");
  if (apiInput && state?.apiBase) {
    apiInput.value = state.apiBase;
  }
  if (state?.consoleUrl) {
    currentConsoleUrl = state.consoleUrl;
  }
  if (!state?.token || !state.user) {
    authView.classList.remove("hidden");
    mainView.classList.add("hidden");
    rolePill.textContent = "Signed Out";
    rolePill.className = "pill pill-muted";
    return;
  }

  authView.classList.add("hidden");
  mainView.classList.remove("hidden");
  userNameEl.textContent = state.user.full_name;
  if (state.isEnterprise) {
    rolePill.textContent = state.user.role;
    rolePill.className = "pill pill-enterprise";
    modeCaptionEl.textContent = "Enterprise Detail Mode (Threat Intel, MITRE, IOCs, Escalation)";
  } else {
    rolePill.textContent = state.user.role;
    rolePill.className = "pill pill-personal";
    modeCaptionEl.textContent = "Personal Mode (Clean Safety Summary)";
  }
  const activeHttpUrl = tab?.url && /^https?:/i.test(tab.url) ? tab.url : state.tabLastUrl;
  if (activeHttpUrl) {
    document.getElementById("url-input").value = activeHttpUrl;
  }
  if (state.lastScan) {
    renderResult(state.lastScan);
  }
}

async function performLogin(email, secret) {
  authError.classList.add("hidden");
  const apiInput = document.getElementById("api-base-input");
  const apiBaseVal = normalizeApiBase(apiInput?.value);
  if (apiInput) apiInput.value = apiBaseVal;
  await chrome.storage.local.set({ aisoc_api_base: apiBaseVal });

  const payload = selectedQuickRole
    ? { type: "AISOC_OWNER_QUICK_LOGIN", role: selectedQuickRole, ownerKey: secret, apiBase: apiBaseVal }
    : { type: "AISOC_LOGIN", email, password: secret, apiBase: apiBaseVal };
  const resp = await sendBgMessage(payload);
  if (!resp?.ok) {
    authError.textContent = resp?.error || `Cannot reach AI-SOC backend (${apiBaseVal})`;
    authError.classList.remove("hidden");
    return;
  }
  selectedQuickRole = null;
  const passInput = document.getElementById("login-password");
  if (passInput) passInput.placeholder = "Password";
  await syncState();
}

document.getElementById("login-email")?.addEventListener("input", () => {
  if (selectedQuickRole) {
    selectedQuickRole = null;
    const passInput = document.getElementById("login-password");
    if (passInput) passInput.placeholder = "Password";
  }
});

document.getElementById("preset-live-btn")?.addEventListener("click", async () => {
  const apiInput = document.getElementById("api-base-input");
  if (apiInput) apiInput.value = LIVE_API_BASE;
  await chrome.storage.local.set({ aisoc_api_base: LIVE_API_BASE });
});

document.getElementById("preset-local-btn")?.addEventListener("click", async () => {
  const apiInput = document.getElementById("api-base-input");
  if (apiInput) apiInput.value = LOCAL_API_BASE;
  await chrome.storage.local.set({ aisoc_api_base: LOCAL_API_BASE });
});

document.querySelectorAll(".demo-login-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    const email = btn.dataset.email || "";
    selectedQuickRole = btn.dataset.role || null;
    const emailInput = document.getElementById("login-email");
    const passInput = document.getElementById("login-password");
    authError.classList.add("hidden");
    if (emailInput) emailInput.value = email;
    if (passInput) {
      passInput.value = "";
      passInput.placeholder = "Enter Access Key";
      passInput.focus();
    }
  });
});

document.getElementById("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const email = document.getElementById("login-email").value.trim();
  const password = document.getElementById("login-password").value;
  await performLogin(email, password);
});

document.getElementById("logout-btn").addEventListener("click", async () => {
  await sendBgMessage({ type: "AISOC_LOGOUT" });
  resultBox.classList.add("hidden");
  await syncState();
});

document.querySelectorAll(".tab").forEach((tabBtn) => {
  tabBtn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
    tabBtn.classList.add("active");
    const target = tabBtn.dataset.tab;
    ["website", "files", "gmail"].forEach((name) => {
      document.getElementById(`tab-${name}`).classList.toggle("hidden", name !== target);
    });
  });
});

document.getElementById("scan-current-tab-btn").addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const state = await sendBgMessage({ type: "AISOC_STATE", tabId: tab?.id });
  const candidate =
    tab?.url && /^https?:/i.test(tab.url)
      ? tab.url
      : state?.tabLastUrl || document.getElementById("url-input").value.trim();
  if (!candidate) {
    scanStatus.textContent = "No http(s) URL on this tab. Enter a URL below or click Test Sample Phishing URL.";
    return;
  }
  document.getElementById("url-input").value = candidate;
  scanStatus.textContent = "Analyzing active website...";
  const resp = await sendBgMessage({ type: "AISOC_INSPECT_URL", url: candidate, tabId: tab?.id });
  scanStatus.textContent = resp?.ok ? "Scan complete." : resp?.error || "Error";
  if (resp?.ok) renderResult(resp.result);
});

document.getElementById("test-sample-url-btn").addEventListener("click", async () => {
  const sampleUrl = "http://secure-login-example.xyz/verify/account";
  document.getElementById("url-input").value = sampleUrl;
  scanStatus.textContent = "Analyzing sample phishing URL...";
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const resp = await sendBgMessage({ type: "AISOC_INSPECT_URL", url: sampleUrl, tabId: tab?.id });
  scanStatus.textContent = resp?.ok ? "Scan complete." : resp?.error || "Error";
  if (resp?.ok) renderResult(resp.result);
});

document.getElementById("scan-url-btn").addEventListener("click", async () => {
  const url = document.getElementById("url-input").value.trim();
  if (!url) return;
  scanStatus.textContent = "Analyzing URL...";
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const resp = await sendBgMessage({ type: "AISOC_INSPECT_URL", url, tabId: tab?.id });
  scanStatus.textContent = resp?.ok ? "Scan complete." : resp?.error || "Error";
  if (resp?.ok) renderResult(resp.result);
});

async function uploadAndScanFile(file) {
  scanStatus.textContent = `Scanning ${file.name}...`;
  const data = await chrome.storage.local.get(["aisoc_token", "aisoc_api_base"]);
  const baseUrl = normalizeApiBase(data.aisoc_api_base || API_BASE);
  if (!data.aisoc_token) {
    scanStatus.textContent = "Please sign in first.";
    return;
  }
  const fd = new FormData();
  fd.append("file", file);
  try {
    const resp = await fetch(`${baseUrl}/api/extension/inspect-file`, {
      method: "POST",
      headers: { Authorization: `Bearer ${data.aisoc_token}` },
      body: fd,
    });
    const res = await resp.json();
    if (!resp.ok) throw new Error(res.detail || "Scan failed");
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    const bgSync = await sendBgMessage({ type: "AISOC_SET_LAST_SCAN", result: res, tabId: tab?.id });
    const finalRes = bgSync?.ok ? bgSync.result : res;
    scanStatus.textContent = "Static file scan complete.";
    renderResult(finalRes);
  } catch (err) {
    scanStatus.textContent = err.message;
  }
}

document.getElementById("scan-file-btn").addEventListener("click", async () => {
  const file = document.getElementById("file-input").files?.[0];
  if (!file) {
    scanStatus.textContent = "Select a file first or click Test EICAR.";
    return;
  }
  await uploadAndScanFile(file);
});

document.getElementById("test-sample-file-btn").addEventListener("click", async () => {
  const eicar = new File(
    ["X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"],
    "eicar_test.txt",
    { type: "text/plain" }
  );
  await uploadAndScanFile(eicar);
});

document.getElementById("scan-open-gmail-btn").addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id || !tab.url?.includes("mail.google.com")) {
    scanStatus.textContent = "Open mail.google.com in the active tab, or click Test Phishing.";
    return;
  }
  const extResp = await sendBgMessage({ type: "AISOC_EXTRACT_GMAIL_TAB", tabId: tab.id, tabUrl: tab.url });
  if (!extResp?.ok || !extResp.email) {
    scanStatus.textContent = extResp?.error || "Open an email thread in Gmail first.";
    return;
  }
  scanStatus.textContent = "Analyzing open Gmail thread...";
  const resp = await sendBgMessage({ type: "AISOC_INSPECT_GMAIL", payload: extResp.email, tabId: tab.id });
  scanStatus.textContent = resp?.ok ? "Gmail analysis complete." : resp?.error || "Error";
  if (resp?.ok) renderResult(resp.result);
});

document.getElementById("test-sample-gmail-btn").addEventListener("click", async () => {
  const sender = "security@micros0ft-verify.xyz";
  const subject = "URGENT: Verify Your Corporate Account Immediately";
  const body = "Click http://secure-login-example.xyz/verify/account within 2 hours or access will be suspended.";
  document.getElementById("gmail-sender").value = sender;
  document.getElementById("gmail-subject").value = subject;
  document.getElementById("gmail-body").value = body;
  scanStatus.textContent = "Analyzing sample phishing email...";
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const resp = await sendBgMessage({ type: "AISOC_INSPECT_GMAIL", payload: { sender, subject, body }, tabId: tab?.id });
  scanStatus.textContent = resp?.ok ? "Email scan complete." : resp?.error || "Error";
  if (resp?.ok) renderResult(resp.result);
});

document.getElementById("scan-gmail-text-btn").addEventListener("click", async () => {
  const sender = document.getElementById("gmail-sender").value.trim();
  const subject = document.getElementById("gmail-subject").value.trim();
  const body = document.getElementById("gmail-body").value.trim();
  if (!body && !subject) return;
  scanStatus.textContent = "Analyzing email message...";
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const resp = await sendBgMessage({ type: "AISOC_INSPECT_GMAIL", payload: { sender, subject, body }, tabId: tab?.id });
  scanStatus.textContent = resp?.ok ? "Email scan complete." : resp?.error || "Error";
  if (resp?.ok) renderResult(resp.result);
});

syncState();
