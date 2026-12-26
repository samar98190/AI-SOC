(() => {
  if (window.__aisocOverlayInjected) return;
  window.__aisocOverlayInjected = true;

  const FILE_EXT_RE = /\.(exe|dll|bat|cmd|ps1|vbs|js|hta|scr|docm|xlsm|zip|rar|pdf|msi)(\?|$)/i;

  function badgeClass(classification) {
    const c = (classification || "").toUpperCase();
    if (["MALICIOUS", "PHISHING", "CRITICAL", "HIGH"].includes(c)) return "aisoc-badge-danger";
    if (["SUSPICIOUS", "MEDIUM"].includes(c)) return "aisoc-badge-warn";
    return "aisoc-badge-safe";
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function removeOverlay() {
    const old = document.getElementById("aisoc-overlay-root");
    if (old) old.remove();
  }

  function renderNormalOverlay(data) {
    removeOverlay();
    const root = document.createElement("div");
    root.id = "aisoc-overlay-root";
    root.innerHTML = `
      <div class="aisoc-card">
        <div class="aisoc-header">
          <span class="aisoc-brand">AI-SOC Personal Guard • ${escapeHtml(data.target_type || "scan")}</span>
          <button class="aisoc-close" id="aisoc-close-btn" title="Close">&times;</button>
        </div>
        <div class="aisoc-row">
          <span class="aisoc-badge ${badgeClass(data.classification)}">${escapeHtml(data.classification)}</span>
          <span class="aisoc-score">Risk ${escapeHtml(data.risk_score_100)} / 100</span>
        </div>
        <div class="aisoc-target">${escapeHtml(data.target || "")}</div>
        <div class="aisoc-advisory">${escapeHtml(data.advisory || data.summary || "")}</div>
      </div>
    `;
    document.body.appendChild(root);
    document.getElementById("aisoc-close-btn")?.addEventListener("click", removeOverlay);
  }

  function renderEnterpriseOverlay(data) {
    removeOverlay();
    const root = document.createElement("div");
    root.id = "aisoc-overlay-root";

    const reasonsHtml = (data.reasons || [])
      .map((r) => `<li>${escapeHtml(r)}</li>`)
      .join("");

    const mitre = data.mitre_attck || {};
    const mitreHtml = mitre.technique_id
      ? `<div class="aisoc-section">
           <div class="aisoc-section-title">MITRE ATT&amp;CK Mapping</div>
           <div><strong>${escapeHtml(mitre.tactic_id)} ${escapeHtml(mitre.tactic)}</strong> &rarr; ${escapeHtml(mitre.technique_id)} ${escapeHtml(mitre.technique)} (${escapeHtml(mitre.sub_technique_id || "")})</div>
         </div>`
      : "";

    let intelHtml = "";
    if (data.threat_intel) {
      const ti = data.threat_intel;
      const dom = ti.domain_info || (ti.domains && ti.domains[0]) || null;
      const whois = dom?.whois ? ` • Age ~${dom.whois.estimated_age_days}d` : "";
      intelHtml = `
        <div class="aisoc-section">
          <div class="aisoc-section-title">Threat Intelligence &amp; IOCs</div>
          <div>Reputation: <strong>${escapeHtml(ti.highest_reputation || dom?.reputation || "neutral")}</strong>${escapeHtml(whois)}</div>
          ${dom?.indicator ? `<div class="aisoc-mono">Domain: ${escapeHtml(dom.indicator)} (${escapeHtml(dom.threat_type || "none")})</div>` : ""}
          ${(data.extracted_urls || []).length ? `<div class="aisoc-mono">URLs (${data.extracted_urls.length}): ${escapeHtml(data.extracted_urls.slice(0, 3).join(", "))}</div>` : ""}
        </div>`;
    }

    let fileHtml = "";
    if (data.hashes || data.yara_matches) {
      const yaraCount = (data.yara_matches || []).length;
      fileHtml = `
        <div class="aisoc-section">
          <div class="aisoc-section-title">Static Malware Telemetry (${escapeHtml(data.execution_policy || "STATIC_ONLY")})</div>
          <div>Type: ${escapeHtml(data.detected_type || data.extension)} • Entropy: ${escapeHtml(data.entropy)} • YARA hits: ${yaraCount}</div>
          ${data.hashes?.sha256 ? `<div class="aisoc-mono">SHA256: ${escapeHtml(data.hashes.sha256)}</div>` : ""}
        </div>`;
    }

    root.innerHTML = `
      <div class="aisoc-card aisoc-card-enterprise">
        <div class="aisoc-header">
          <span class="aisoc-brand">AI-SOC Enterprise SOC • Detailed Popup</span>
          <button class="aisoc-close" id="aisoc-close-btn" title="Close">&times;</button>
        </div>
        <div class="aisoc-row">
          <span class="aisoc-badge ${badgeClass(data.classification)}">${escapeHtml(data.classification)}</span>
          <span class="aisoc-score">Risk ${escapeHtml(data.risk_score_100)}/100 ${data.confidence_pct ? `(${escapeHtml(data.confidence_pct)}% conf)` : ""}</span>
        </div>
        <div class="aisoc-target"><strong>Target (${escapeHtml(data.target_type)}):</strong> ${escapeHtml(data.target || "")}</div>
        ${data.advisory ? `<div class="aisoc-advisory">${escapeHtml(data.advisory)}</div>` : ""}
        ${reasonsHtml ? `<div class="aisoc-section"><div class="aisoc-section-title">AI Detection Signals</div><ul class="aisoc-list">${reasonsHtml}</ul></div>` : ""}
        ${mitreHtml}
        ${intelHtml}
        ${fileHtml}
        <div class="aisoc-actions">
          <button class="aisoc-btn aisoc-btn-primary" id="aisoc-escalate-btn">Escalate to SOC Incident</button>
          <a class="aisoc-btn aisoc-btn-secondary" href="${escapeHtml(data.console_url || "https://ai-soc-platform-0w25.onrender.com/enterprise/incidents")}" target="_blank" rel="noopener">Open SOC Console</a>
        </div>
        <div id="aisoc-escalate-status" class="aisoc-mono" style="margin-top:6px;"></div>
      </div>
    `;
    document.body.appendChild(root);
    document.getElementById("aisoc-close-btn")?.addEventListener("click", removeOverlay);
    document.getElementById("aisoc-escalate-btn")?.addEventListener("click", () => {
      const statusEl = document.getElementById("aisoc-escalate-status");
      if (statusEl) statusEl.textContent = "Escalating to SOC Incident queue...";
      chrome.runtime.sendMessage(
        {
          type: "AISOC_ESCALATE",
          payload: {
            target_type: data.target_type || "website",
            target: data.target || window.location.href,
            severity: data.risk_score_100 >= 80 ? "CRITICAL" : "HIGH",
            summary: (data.reasons || []).slice(0, 2).join("; "),
          },
        },
        (resp) => {
          if (!statusEl) return;
          if (chrome.runtime.lastError) {
            statusEl.textContent = `Error: ${chrome.runtime.lastError.message}`;
            return;
          }
          if (resp?.ok) {
            const incList = (resp.result?.correlated_incidents || []).join(", ") || "Queued";
            statusEl.textContent = `Escalated Alert #${resp.result?.alert_id} (${resp.result?.severity}) -> Incident: ${incList}`;
          } else {
            statusEl.textContent = `Escalation failed: ${resp?.error || "Unauthorized"}`;
          }
        }
      );
    });
  }

  function showResultOverlay(data) {
    if (!data) return;
    if (data.detail_mode === "enterprise") {
      renderEnterpriseOverlay(data);
    } else {
      renderNormalOverlay(data);
    }
  }

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg?.type === "AISOC_SHOW_RESULT") {
      showResultOverlay(msg.payload);
      sendResponse?.({ ok: true });
    }
  });

  // Intercept clicks on links/files across any website (handling text-node targets safely)
  document.addEventListener(
    "click",
    (e) => {
      const targetEl = e.target instanceof Element ? e.target : e.target?.parentElement;
      const anchor = targetEl?.closest?.("a[href]");
      if (!anchor) return;
      const href = anchor.href;
      if (!href || !/^https?:/i.test(href)) return;
      if (window.location.hostname === "mail.google.com" && href.startsWith("https://mail.google.com/")) return;

      if (FILE_EXT_RE.test(href) || anchor.hasAttribute("download")) {
        const filename = href.split("?")[0].split("/").pop() || "downloaded_file";
        chrome.runtime.sendMessage({
          type: "AISOC_INSPECT_DOWNLOAD",
          payload: { filename, url: href, mime_type: "", file_size: 0 },
        });
      } else if (anchor.hostname && anchor.hostname !== window.location.hostname) {
        chrome.runtime.sendMessage({ type: "AISOC_INSPECT_URL", url: href });
      }
    },
    true
  );
})();
