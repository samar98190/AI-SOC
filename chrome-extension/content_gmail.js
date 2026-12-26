(() => {
  if (window.__aisocGmailInjected) return;
  window.__aisocGmailInjected = true;

  let lastScannedKey = "";
  let scanTimer = null;

  function extractOpenGmailMessage() {
    const subjectEl = document.querySelector("h2.hP, [data-thread-perm-id] h2, [role='main'] h2");
    const senderEl = document.querySelector("span.gD[email], .gD");
    const bodyEls = document.querySelectorAll(".a3s.aiL, .a3s, [data-message-id] .ii.gt");

    const subject = subjectEl?.textContent?.trim() || "";
    const sender = senderEl?.getAttribute("email") || senderEl?.textContent?.trim() || "";
    const body = Array.from(bodyEls)
      .map((el) => el.innerText || el.textContent || "")
      .join("\n")
      .trim();

    if (!subject && !body) return null;
    return { sender, subject, body: body.slice(0, 4000) };
  }

  function injectInlineScanButton() {
    const headerBar = document.querySelector("div.ha, .nH .ha");
    if (!headerBar || document.getElementById("aisoc-gmail-scan-btn")) return;

    const btn = document.createElement("button");
    btn.id = "aisoc-gmail-scan-btn";
    btn.type = "button";
    btn.textContent = "Scan with AI-SOC";
    btn.style.cssText =
      "margin-left:10px;padding:4px 10px;border-radius:999px;border:1px solid #06b6d4;background:#0f172a;color:#22d3ee;font-size:11px;font-weight:700;cursor:pointer;";
    btn.addEventListener("click", () => {
      lastScannedKey = "";
      triggerGmailInspection();
    });
    headerBar.appendChild(btn);
  }

  function triggerGmailInspection() {
    injectInlineScanButton();
    const emailData = extractOpenGmailMessage();
    if (!emailData) return;
    const key = `${emailData.sender}|${emailData.subject}|${emailData.body.slice(0, 120)}`;
    if (key === lastScannedKey) return;
    lastScannedKey = key;

    chrome.runtime.sendMessage({
      type: "AISOC_INSPECT_GMAIL",
      payload: emailData,
    });
  }

  // Trigger inspection on Gmail clicks (with retry for async DOM load)
  document.addEventListener("click", (e) => {
    const el = e.target instanceof Element ? e.target : e.target?.parentElement;
    const clickedEmail = el?.closest?.("tr.zA, .hP, .adn, .a3s, [role='listitem']");
    if (!clickedEmail) return;
    clearTimeout(scanTimer);
    scanTimer = setTimeout(triggerGmailInspection, 900);
  });

  // Watch Gmail main container for thread navigation changes
  const observer = new MutationObserver(() => {
    if (document.querySelector("h2.hP") && document.querySelector(".a3s")) {
      clearTimeout(scanTimer);
      scanTimer = setTimeout(triggerGmailInspection, 600);
    }
  });
  if (document.body) {
    observer.observe(document.body, { childList: true, subtree: true });
  }

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg?.type === "AISOC_EXTRACT_GMAIL") {
      sendResponse({ ok: true, email: extractOpenGmailMessage() });
    }
  });
})();
