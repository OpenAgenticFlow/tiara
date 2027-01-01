const NATIVE_HOST_NAME = "dev.opentiara.host";

let port = null;
let reconnectTimer = null;

function connectNativeHost() {
  if (port) return port;
  try {
    port = chrome.runtime.connectNative(NATIVE_HOST_NAME);
  } catch {
    port = null;
    return null;
  }
  port.onMessage.addListener((msg) => {
    void handleHostMessage(msg);
  });
  port.onDisconnect.addListener(() => {
    port = null;
    if (reconnectTimer) clearTimeout(reconnectTimer);
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      connectNativeHost();
    }, 2000);
  });
  return port;
}

function sendResponse(payload) {
  if (!port) return;
  try {
    port.postMessage(payload);
  } catch {
    // Ignore transient disconnect
  }
}

async function getActiveTab() {
  const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return activeTab || null;
}

async function resolveTargetTab(tabId) {
  const numericId = Number(tabId);
  if (tabId !== undefined && tabId !== null && Number.isInteger(numericId) && numericId > 0) {
    try {
      const tab = await chrome.tabs.get(numericId);
      return tab || null;
    } catch {
      return null;
    }
  }
  return getActiveTab();
}

function parseOrigin(rawUrl) {
  try {
    const parsed = new URL(String(rawUrl || ""));
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.origin;
    }
    return "";
  } catch {
    return "";
  }
}

async function handleHostMessage(msg) {
  if (!msg || typeof msg !== "object") return;
  const requestId = String(msg.requestId || "");

  if (msg.type === "ping") {
    sendResponse({ type: "pong", requestId, ok: true });
    return;
  }

  if (msg.type === "list_tabs") {
    try {
      const activeTab = await getActiveTab();
      const tabs = activeTab?.id && activeTab.url
        ? [{
            id: activeTab.id,
            title: String(activeTab.title || "Untitled Tab"),
            url: String(activeTab.url),
            origin: parseOrigin(activeTab.url),
          }]
        : [];
      sendResponse({ type: "list_tabs_result", requestId, tabs });
    } catch {
      sendResponse({ type: "list_tabs_result", requestId, tabs: [] });
    }
    return;
  }

  if (msg.type === "capture_frame") {
    try {
      const hasPinnedTabId = msg.tabId !== undefined && msg.tabId !== null;
      const activeTab = await resolveTargetTab(msg.tabId);
      if (!activeTab?.id) {
        sendResponse({ type: "error", requestId, code: "NO_ACTIVE_TAB" });
        return;
      }
      if (hasPinnedTabId && !activeTab.active) {
        sendResponse({ type: "error", requestId, code: "TAB_NOT_ACTIVE" });
        return;
      }
      const expectedOrigin = parseOrigin(msg.origin);
      const activeOrigin = parseOrigin(activeTab.url);
      if (expectedOrigin && activeOrigin !== expectedOrigin) {
        sendResponse({ type: "error", requestId, code: "DOM_ORIGIN_MISMATCH" });
        return;
      }
      const quality = Math.max(25, Math.min(95, Math.round(Number(msg.quality) || 65)));
      const dataUri = await chrome.tabs.captureVisibleTab(activeTab.windowId, {
        format: "jpeg",
        quality,
      });
      sendResponse({ type: "capture_frame_result", requestId, dataUri });
    } catch {
      sendResponse({ type: "error", requestId, code: "CAPTURE_FAILED" });
    }
    return;
  }

  if (msg.type === "takeover_action") {
    try {
      const activeTab = await resolveTargetTab(msg.tabId);
      if (!activeTab?.id || !activeTab.url) {
        sendResponse({ type: "error", requestId, code: "NO_ACTIVE_TAB" });
        return;
      }
      const expectedOrigin = parseOrigin(msg.origin);
      const activeOrigin = new URL(activeTab.url).origin;
      if (expectedOrigin && activeOrigin !== expectedOrigin) {
        sendResponse({ type: "error", requestId, code: "DOM_ORIGIN_MISMATCH" });
        return;
      }
      const action = msg.action || {};
      const [execResult] = await chrome.scripting.executeScript({
        target: { tabId: activeTab.id },
        args: [action, expectedOrigin],
        func: (act, orig) => {
          if (orig && location.origin !== orig) {
            return { ok: false, code: "DOM_ORIGIN_MISMATCH" };
          }
          const w = window.innerWidth || 1280;
          const h = window.innerHeight || 800;
          if (act.type === "click") {
            const x = Math.round(Math.max(0, Math.min(1, Number(act.x) || 0)) * w);
            const y = Math.round(Math.max(0, Math.min(1, Number(act.y) || 0)) * h);
            const el = document.elementFromPoint(x, y);
            if (el) {
              el.focus?.();
              el.dispatchEvent(new PointerEvent("pointerdown", { bubbles: true, clientX: x, clientY: y }));
              el.dispatchEvent(new MouseEvent("mousedown", { bubbles: true, clientX: x, clientY: y }));
              el.dispatchEvent(new PointerEvent("pointerup", { bubbles: true, clientX: x, clientY: y }));
              el.dispatchEvent(new MouseEvent("mouseup", { bubbles: true, clientX: x, clientY: y }));
              el.click?.();
            }
            return { ok: true, label: `Extension tap (${x}, ${y})` };
          }
          if (act.type === "drag") {
            const sx = Math.round(Math.max(0, Math.min(1, Number(act.x1) || 0)) * w);
            const sy = Math.round(Math.max(0, Math.min(1, Number(act.y1) || 0)) * h);
            const ex = Math.round(Math.max(0, Math.min(1, Number(act.x2) || 0)) * w);
            const ey = Math.round(Math.max(0, Math.min(1, Number(act.y2) || 0)) * h);
            const steps = Math.max(2, Math.min(30, Number(act.steps) || 10));
            const target = document.elementFromPoint(sx, sy) || document.body;
            target.dispatchEvent(new PointerEvent("pointerdown", { bubbles: true, clientX: sx, clientY: sy }));
            target.dispatchEvent(new MouseEvent("mousedown", { bubbles: true, clientX: sx, clientY: sy }));
            for (let i = 1; i <= steps; i += 1) {
              const r = i / steps;
              const mx = Math.round(sx + (ex - sx) * r);
              const my = Math.round(sy + (ey - sy) * r);
              target.dispatchEvent(new PointerEvent("pointermove", { bubbles: true, clientX: mx, clientY: my, buttons: 1 }));
              target.dispatchEvent(new MouseEvent("mousemove", { bubbles: true, clientX: mx, clientY: my, buttons: 1 }));
            }
            target.dispatchEvent(new PointerEvent("pointerup", { bubbles: true, clientX: ex, clientY: ey }));
            target.dispatchEvent(new MouseEvent("mouseup", { bubbles: true, clientX: ex, clientY: ey }));
            return { ok: true, label: `Extension drag (${sx}, ${sy}) → (${ex}, ${ey})` };
          }
          if (act.type === "type") {
            const el = document.activeElement;
            if (el && ("value" in el)) {
              const val = String(act.text || "");
              el.value = String(el.value || "") + val;
              el.dispatchEvent(new Event("input", { bubbles: true }));
              el.dispatchEvent(new Event("change", { bubbles: true }));
            }
            return { ok: true };
          }
          if (act.type === "key") {
            const el = document.activeElement || document.body;
            const key = String(act.key || "Enter");
            el.dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true }));
            el.dispatchEvent(new KeyboardEvent("keyup", { key, bubbles: true }));
            if (key === "Enter" && el.form?.requestSubmit) el.form.requestSubmit();
            return { ok: true };
          }
          if (act.type === "scroll") {
            window.scrollBy({ top: Number(act.deltaY) || 320, behavior: "instant" });
            return { ok: true };
          }
          return { ok: false, code: "UNSUPPORTED_ACTION" };
        },
      });
      const out = execResult?.result || { ok: false, code: "EXECUTE_FAILED" };
      sendResponse({ type: "takeover_action_result", requestId, ...out });
    } catch {
      sendResponse({ type: "error", requestId, code: "TAKEOVER_ACTION_EXCEPTION" });
    }
    return;
  }

  if (msg.type === "read_dom_text") {
    try {
      const selector = String(msg.selector || "").trim();
      const expectedOrigin = parseOrigin(msg.origin);
      if (
        !selector ||
        /(?:password|passcode|passwd|pwd|otp|totp|one-time-code|2fa|mfa|\bpin\b|cvv|cvc|cc-|secret|token|authcode|verify-?code)/i.test(
          selector,
        ) ||
        /(?:^|[\s>+~,(])(?:input|textarea|select|option|script|style|noscript)\b/i.test(selector) ||
        /contenteditable/i.test(selector)
      ) {
        sendResponse({ type: "read_dom_text_result", requestId, found: false, forbidden: true, text: "" });
        return;
      }
      const activeTab = await resolveTargetTab(msg.tabId);
      if (!activeTab?.id || !activeTab.url) {
        sendResponse({ type: "read_dom_text_result", requestId, found: false, originMismatch: false, text: "" });
        return;
      }
      const activeOrigin = parseOrigin(activeTab.url);
      if (expectedOrigin && activeOrigin !== expectedOrigin) {
        sendResponse({ type: "read_dom_text_result", requestId, found: false, originMismatch: true, text: "" });
        return;
      }
      const [execResult] = await chrome.scripting.executeScript({
        target: { tabId: activeTab.id },
        args: [selector, expectedOrigin],
        func: (sel, orig) => {
          if (orig && location.origin !== orig) {
            return { found: false, originMismatch: true, forbidden: false, text: "" };
          }
          const el = document.querySelector(sel);
          if (!el) return { found: false, originMismatch: false, forbidden: false, text: "" };
          const tag = (el.tagName || "").toLowerCase();
          const forbiddenTags = new Set(["input", "textarea", "select", "option", "script", "style", "noscript"]);
          const sensitiveRx = /(?:password|passcode|passwd|otp|totp|one-time-code|2fa|mfa|\bpin\b|cvv|cvc|cc-|secret|token)/i;
          if (
            forbiddenTags.has(tag) ||
            el.isContentEditable ||
            el.hasAttribute?.("contenteditable") ||
            el.dataset?.tiaraMasked === "1" ||
            el.closest?.("input, textarea, select, [contenteditable], [data-tiara-masked='1']") ||
            el.querySelector?.("input, textarea, select, [contenteditable], [data-tiara-masked='1']")
          ) {
            return { found: false, originMismatch: false, forbidden: true, text: "" };
          }
          const attrVals = [
            el.getAttribute?.("name"),
            el.id,
            el.getAttribute?.("autocomplete"),
            el.getAttribute?.("aria-label"),
            el.getAttribute?.("placeholder"),
            typeof el.className === "string" ? el.className : "",
          ];
          if (attrVals.some((v) => v && sensitiveRx.test(String(v)))) {
            return { found: false, originMismatch: false, forbidden: true, text: "" };
          }
          if (el.hidden || el.getAttribute?.("aria-hidden") === "true") {
            return { found: false, originMismatch: false, forbidden: true, text: "" };
          }
          try {
            const st = window.getComputedStyle(el);
            if (st.display === "none" || st.visibility === "hidden" || st.opacity === "0") {
              return { found: false, originMismatch: false, forbidden: true, text: "" };
            }
          } catch {}
          const raw = String(el.innerText || "");
          return {
            found: true,
            originMismatch: false,
            forbidden: false,
            text: raw.replace(/\s+/g, " ").trim().slice(0, 160),
          };
        },
      });
      sendResponse({ type: "read_dom_text_result", requestId, ...(execResult?.result || {}) });
    } catch {
      sendResponse({ type: "read_dom_text_result", requestId, found: false, text: "" });
    }
    return;
  }

  if (msg.type === "capture_page_state") {
    try {
      const activeTab = await resolveTargetTab(msg.tabId);
      if (!activeTab?.id || !activeTab.url) {
        sendResponse({ type: "capture_page_state_result", requestId, captured: false, originMismatch: false, snapshot: null });
        return;
      }
      const expectedOrigin = parseOrigin(msg.origin);
      const activeOrigin = parseOrigin(activeTab.url);
      if (expectedOrigin && activeOrigin !== expectedOrigin) {
        sendResponse({ type: "capture_page_state_result", requestId, captured: false, originMismatch: true, code: "DOM_ORIGIN_MISMATCH", snapshot: null });
        return;
      }
      const [execResult] = await chrome.scripting.executeScript({
        target: { tabId: activeTab.id },
        args: [expectedOrigin],
        func: (orig) => {
          if (orig && location.origin !== orig) {
            return { captured: false, originMismatch: true, snapshot: null };
          }
          const isMaskedOrSecret = (el) => {
            if (!el || el.nodeType !== 1) return false;
            const tag = (el.tagName || "").toLowerCase();
            if (tag === "input" || tag === "textarea" || tag === "select") {
              const type = (el.getAttribute?.("type") || "").toLowerCase();
              if (tag === "input" && (type === "submit" || type === "button")) return false;
              return true;
            }
            if (el.dataset?.tiaraMasked === "1") return true;
            const cls = String(el.className || "").toLowerCase();
            if (/(?:password|otp|secret|token|masked)/i.test(cls)) return true;
            return false;
          };
          const hasSecretAncestor = (el) => {
            let cur = el;
            let depth = 0;
            while (cur && cur.nodeType === 1 && depth < 12) {
              if (isMaskedOrSecret(cur)) return true;
              cur = cur.parentElement;
              depth += 1;
            }
            return false;
          };
          const isVisible = (el) => {
            if (!el || el.nodeType !== 1 || el.hidden) return false;
            try {
              const st = window.getComputedStyle(el);
              if (st.display === "none" || st.visibility === "hidden" || st.opacity === "0") return false;
            } catch {}
            return true;
          };
          const headingEl = Array.from(document.querySelectorAll("h1, h2")).find((el) => isVisible(el) && !isMaskedOrSecret(el));
          const amountRx = /(?:[$€£¥₩]\s?\d[\d,.]*|\b\d[\d,.]*\s?(?:USD|EUR|GBP|KRW|JPY)\b)/g;
          // Keep in lockstep with EXTRACTABLE_RISK_WARNING_PATTERNS in src/core/binding.mjs
          // (duplicated here because the MV3 content-script function cannot import Node modules).
          const riskPatterns = [
            { code: "FINAL_SALE", regex: /(?:\bfinal[ \t]+sale\b|\ball[ \t]+sales[ \t]+final\b)/i },
            { code: "NON_REFUNDABLE", regex: /(?:\bnon[- ]?refundable\b|\bno[ \t]+refunds?\b|\bno[ \t]+returns?\b|환불[ \t]*불가|반품[ \t]*불가|청약철회[ \t]*불가)/i },
            { code: "AUTO_RENEWAL", regex: /(?:\bauto[- ]?renew(?:s|al|ing)?\b|\bautomatically[ \t]+renews?\b|\brecurring[ \t]+(?:charge|billing|payment)s?\b|자동[ \t]*결제|자동[ \t]*갱신)/i },
            { code: "RETURN_WINDOW", regex: /(?:\b\d{1,3}[ \t-]?days?[ \t]+(?:return|returns|refund|exchange|money[- ]back)\b|\breturns?[ \t]+(?:window|period)\b|\breturns?[ \t]+(?:accepted[ \t]+)?(?:within|for)[ \t]+\d{1,3}[ \t]+days?\b|\d{1,3}[ \t]*일[ \t]*(?:이내)?[ \t]*(?:반품|교환|환불)|(?:반품|교환|환불)[ \t]*(?:기한|가능[ \t]*기간))/i },
            { code: "EXCHANGE_ONLY", regex: /(?:\bexchanges?[ \t]+only\b|\bonly[ \t]+exchanges?\b|교환[ \t]*만[ \t]*(?:가능|됩니다)?|교환[ \t]*전용)/i },
            { code: "STORE_CREDIT", regex: /(?:\bstore[ \t-]?credit\b|\bmerchandise[ \t]+credit\b|스토어[ \t]*크레딧|상품권[ \t]*(?:으로)?[ \t]*만[ \t]*(?:환불|지급)|적립금[ \t]*(?:으로)?[ \t]*만[ \t]*(?:환불|지급))/i },
          ];
          const amountSet = new Set();
          const riskSet = new Set();
          const RISK_TEXT_LIMIT = 12000;
          let riskText = "";
          if (document.body) {
            const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
            let visited = 0;
            let node;
            while ((node = walker.nextNode()) && visited < 1500) {
              visited += 1;
              const parent = node.parentElement;
              if (!parent || !isVisible(parent) || hasSecretAncestor(parent)) continue;
              const pTag = (parent.tagName || "").toLowerCase();
              if (pTag === "script" || pTag === "style" || pTag === "noscript") continue;
              const text = String(node.nodeValue || "");
              if (!text) continue;
              if (riskText.length < RISK_TEXT_LIMIT) {
                riskText += " " + text.slice(0, RISK_TEXT_LIMIT - riskText.length);
              }
              if (amountSet.size < 8) {
                const matches = text.match(amountRx);
                if (matches) {
                  for (const m of matches) {
                    const cleaned = m.replace(/\s+/g, " ").trim().slice(0, 48);
                    if (cleaned) amountSet.add(cleaned);
                    if (amountSet.size >= 8) break;
                  }
                }
              }
            }
            for (const item of riskPatterns) {
              if (item.regex.test(riskText)) riskSet.add(item.code);
            }
          }
          const btnSet = new Set();
          for (const el of document.querySelectorAll('button, input[type="submit"], [role="button"]')) {
            if (btnSet.size >= 6 || !isVisible(el)) continue;
            const tag = (el.tagName || "").toLowerCase();
            if (tag === "input") {
              const type = (el.getAttribute?.("type") || "").toLowerCase();
              if (type !== "submit" && type !== "button") continue;
              const lbl = String(el.getAttribute?.("value") || el.getAttribute?.("aria-label") || "").replace(/\s+/g, " ").trim().slice(0, 64);
              if (lbl) btnSet.add(lbl);
            } else if (!isMaskedOrSecret(el)) {
              const lbl = String(el.innerText || el.textContent || el.getAttribute?.("aria-label") || "").replace(/\s+/g, " ").trim().slice(0, 64);
              if (lbl) btnSet.add(lbl);
            }
          }
          const formSet = new Set();
          for (const f of document.querySelectorAll("form")) {
            if (formSet.size >= 4) break;
            const raw = f.getAttribute?.("action") || "";
            if (!raw) continue;
            try {
              const u = new URL(raw, location.origin);
              if (u.protocol === "http:" || u.protocol === "https:") {
                formSet.add(u.origin + u.pathname);
              }
            } catch {}
          }
          const snapshot = {
            origin: location.origin || "",
            pathname: location.pathname || "/",
            title: document.title || "",
            heading: headingEl ? String(headingEl.innerText || headingEl.textContent || "").replace(/\s+/g, " ").trim().slice(0, 160) : "",
            visibleAmounts: Array.from(amountSet),
            primaryButtons: Array.from(btnSet),
            formActions: Array.from(formSet),
          };
          if (riskSet.size > 0) snapshot.riskWarnings = Array.from(riskSet).sort();
          return {
            captured: true,
            originMismatch: false,
            snapshot,
          };
        },
      });
      sendResponse({ type: "capture_page_state_result", requestId, ...(execResult?.result || { captured: false, originMismatch: false, snapshot: null }) });
    } catch {
      sendResponse({ type: "capture_page_state_result", requestId, captured: false, originMismatch: false, snapshot: null });
    }
    return;
  }

  if (msg.type === "read_summary") {
    try {
      const activeTab = await resolveTargetTab(msg.tabId);
      if (!activeTab?.id || !activeTab.url) {
        sendResponse({ type: "read_summary_result", requestId, title: "", origin: "", snippet: "" });
        return;
      }
      const expectedOrigin = parseOrigin(msg.origin);
      const activeOrigin = parseOrigin(activeTab.url);
      if (expectedOrigin && activeOrigin !== expectedOrigin) {
        sendResponse({ type: "error", requestId, code: "DOM_ORIGIN_MISMATCH" });
        return;
      }
      const [execResult] = await chrome.scripting.executeScript({
        target: { tabId: activeTab.id },
        args: [expectedOrigin],
        func: (orig) => {
          if (orig && location.origin !== orig) {
            return { originMismatch: true, title: "", origin: location.origin || "", snippet: "" };
          }
          return {
            title: document.title || "",
            origin: location.origin || "",
            snippet: (document.body?.innerText || "").replace(/\s+/g, " ").slice(0, 260),
          };
        },
      });
      if (execResult?.result?.originMismatch) {
        sendResponse({ type: "error", requestId, code: "DOM_ORIGIN_MISMATCH" });
        return;
      }
      sendResponse({ type: "read_summary_result", requestId, ...(execResult?.result || {}) });
    } catch {
      sendResponse({ type: "read_summary_result", requestId, title: "", origin: "", snippet: "" });
    }
    return;
  }

  if (msg.type !== "blind_inject") {
    sendResponse({
      type: "error",
      requestId,
      code: "UNSUPPORTED_MESSAGE_TYPE",
    });
    return;
  }

  const expectedOrigin = parseOrigin(msg.origin);
  const selector = String(msg.selector || "");
  const maskInput = msg.maskInput !== false;
  const autoSubmit = Boolean(msg.autoSubmit);
  let secretValue = typeof msg.secret === "string" ? msg.secret : "";

  try {
    if (!expectedOrigin || !selector || !secretValue) {
      sendResponse({
        type: "blind_inject_result",
        requestId,
        injected: false,
        reason: "INVALID_PAYLOAD",
      });
      return;
    }

    const activeTab = await resolveTargetTab(msg.tabId);
    if (!activeTab?.id || !activeTab.url) {
      sendResponse({
        type: "blind_inject_result",
        requestId,
        injected: false,
        reason: "NO_ACTIVE_TAB",
      });
      return;
    }

    let activeOrigin = "";
    try {
      activeOrigin = new URL(activeTab.url).origin;
    } catch {
      activeOrigin = "";
    }

    if (activeOrigin !== expectedOrigin) {
      sendResponse({
        type: "blind_inject_result",
        requestId,
        injected: false,
        reason: "DOM_ORIGIN_MISMATCH",
      });
      return;
    }

    const [execResult] = await chrome.scripting.executeScript({
      target: { tabId: activeTab.id },
      args: [selector, secretValue, expectedOrigin, maskInput, autoSubmit],
      func: (sel, secret, orig, doMask, doSubmit) => {
        if (location.origin !== orig) {
          return { injected: false, reason: "DOM_ORIGIN_MISMATCH" };
        }

        const queryDeep = (root, targetSel, depth = 0, budget = { left: 2000 }) => {
          if (!root || depth > 4 || budget.left <= 0) return null;
          try {
            const direct = root.querySelector(targetSel);
            if (direct) return direct;
          } catch {
            return null;
          }
          const nodes = root.querySelectorAll ? root.querySelectorAll("*") : [];
          for (const node of nodes) {
            budget.left -= 1;
            if (budget.left <= 0) return null;
            if (node.shadowRoot) {
              const hit = queryDeep(node.shadowRoot, targetSel, depth + 1, budget);
              if (hit) return hit;
            }
            if ((node.tagName || "").toUpperCase() === "IFRAME") {
              try {
                const doc = node.contentDocument;
                if (doc && (!orig || (doc.defaultView?.location?.origin || "") === orig)) {
                  const hit = queryDeep(doc, targetSel, depth + 1, budget);
                  if (hit) return hit;
                }
              } catch {
                // Cross-origin iframe skipped
              }
            }
          }
          return null;
        };

        const el = queryDeep(document, sel);
        if (!el) {
          return { injected: false, reason: "SELECTOR_NOT_FOUND" };
        }

        const maskEl = (input) => {
          if (!doMask || !input || input.tagName !== "INPUT") return;
          if (String(input.type || "text").toLowerCase() === "password") return;
          try {
            input.style.setProperty("-webkit-text-security", "disc", "important");
            input.style.setProperty("text-security", "disc", "important");
            input.dataset.tiaraMasked = "1";
          } catch {
            // ignore style errors
          }
        };

        const setInputVal = (input, val) => {
          const view = input.ownerDocument?.defaultView || window;
          const proto = input.tagName === "TEXTAREA"
            ? view.HTMLTextAreaElement?.prototype
            : view.HTMLInputElement?.prototype;
          const setter = proto ? Object.getOwnPropertyDescriptor(proto, "value")?.set : null;
          if (setter) setter.call(input, val);
          else input.value = val;
          input.dispatchEvent(new Event("input", { bubbles: true }));
          input.dispatchEvent(new Event("change", { bubbles: true }));
        };

        let lastEl = el;
        let splitCount = 1;
        const isSingleCharBox =
          el.tagName === "INPUT" && (el.maxLength === 1 || el.getAttribute("maxlength") === "1");

        if (isSingleCharBox && secret.length > 1) {
          const scope = el.form || el.parentElement?.parentElement || el.parentElement || el.getRootNode?.() || document;
          const allBoxes = Array.from(scope.querySelectorAll('input:not([type="hidden"]):not([disabled])')).filter(
            (inp) => inp.maxLength === 1 || inp.getAttribute("maxlength") === "1",
          );
          const startIdx = allBoxes.indexOf(el);
          const boxes = startIdx >= 0 ? allBoxes.slice(startIdx, startIdx + secret.length) : [];
          if (boxes.length === secret.length) {
            for (let i = 0; i < secret.length; i += 1) {
              maskEl(boxes[i]);
              boxes[i].focus?.();
              setInputVal(boxes[i], secret[i]);
              boxes[i].dispatchEvent(new KeyboardEvent("keyup", { key: secret[i], bubbles: true }));
            }
            lastEl = boxes[boxes.length - 1];
            splitCount = secret.length;
          } else {
            maskEl(el);
            el.focus?.();
            try {
              const dt = new DataTransfer();
              dt.setData("text/plain", secret);
              el.dispatchEvent(new ClipboardEvent("paste", { clipboardData: dt, bubbles: true, cancelable: true }));
            } catch {
              // ignore ClipboardEvent fallback
            }
            if (!el.value) setInputVal(el, secret);
          }
        } else {
          maskEl(el);
          el.focus?.();
          setInputVal(el, secret);
        }

        let submitted = false;
        if (doSubmit) {
          try {
            if (lastEl.form?.requestSubmit) {
              lastEl.form.requestSubmit();
              submitted = true;
            } else if (lastEl.form?.submit) {
              lastEl.form.submit();
              submitted = true;
            } else {
              lastEl.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", code: "Enter", bubbles: true }));
              lastEl.dispatchEvent(new KeyboardEvent("keyup", { key: "Enter", code: "Enter", bubbles: true }));
              submitted = true;
            }
          } catch {
            submitted = false;
          }
        }

        return {
          injected: true,
          reason: null,
          masked: doMask,
          splitCount,
          submitted,
        };
      },
    });

    const outcome = execResult?.result || { injected: false, reason: "EXECUTE_FAILED" };
    sendResponse({
      type: "blind_inject_result",
      requestId,
      injected: Boolean(outcome.injected),
      reason: outcome.reason || null,
      masked: Boolean(outcome.masked),
      splitCount: Number(outcome.splitCount) || 1,
      submitted: Boolean(outcome.submitted),
    });
  } catch {
    sendResponse({
      type: "blind_inject_result",
      requestId,
      injected: false,
      reason: "INJECT_EXCEPTION",
    });
  } finally {
    secretValue = "";
  }
}

chrome.runtime.onInstalled.addListener(() => {
  connectNativeHost();
});

chrome.runtime.onStartup.addListener(() => {
  connectNativeHost();
});
