import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";
import { fileURLToPath } from "node:url";
import { assertLinearSafeRegex } from "../src/guard/index.mjs";
import {
  EXTRACTABLE_RISK_WARNING_PATTERNS,
  computePageStateDigest,
  extractCheckoutRiskWarnings,
  normalizePageStateSnapshot,
} from "../src/core/binding.mjs";
import { ChromeCdpNode } from "../src/nodes/chrome-cdp.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BG_PATH = path.resolve(__dirname, "../extensions/chrome/background.js");
const UI_PATH = path.resolve(__dirname, "../src/web/index.html");

test("issue #199: return-window, exchange-only & store-credit patterns are linear-safe (EN/KR)", () => {
  const codes = EXTRACTABLE_RISK_WARNING_PATTERNS.map((p) => p.code);
  assert.deepEqual(codes, [
    "FINAL_SALE",
    "NON_REFUNDABLE",
    "AUTO_RENEWAL",
    "RETURN_WINDOW",
    "EXCHANGE_ONLY",
    "STORE_CREDIT",
  ]);
  for (const pattern of EXTRACTABLE_RISK_WARNING_PATTERNS) {
    assert.doesNotThrow(() => assertLinearSafeRegex(`(?i)${pattern.source}`));
  }

  const en = extractCheckoutRiskWarnings(
    "Final sale. 30-day return window. Exchange only. Refunds issued as store credit only.",
  );
  assert.deepEqual(en, ["EXCHANGE_ONLY", "FINAL_SALE", "RETURN_WINDOW", "STORE_CREDIT"]);

  assert.deepEqual(extractCheckoutRiskWarnings("Returns accepted within 14 days"), ["RETURN_WINDOW"]);
  assert.deepEqual(extractCheckoutRiskWarnings("30 day money-back guarantee"), ["RETURN_WINDOW"]);
  assert.deepEqual(extractCheckoutRiskWarnings("Only exchange available on this item"), ["EXCHANGE_ONLY"]);
  assert.deepEqual(extractCheckoutRiskWarnings("Merchandise credit only"), ["STORE_CREDIT"]);

  assert.deepEqual(extractCheckoutRiskWarnings("30일 이내 반품 가능"), ["RETURN_WINDOW"]);
  assert.deepEqual(extractCheckoutRiskWarnings("반품 기한: 14일"), ["RETURN_WINDOW"]);
  assert.deepEqual(extractCheckoutRiskWarnings("교환만 가능합니다"), ["EXCHANGE_ONLY"]);
  assert.deepEqual(extractCheckoutRiskWarnings("상품권으로만 환불"), ["STORE_CREDIT"]);
  assert.deepEqual(extractCheckoutRiskWarnings("스토어 크레딧으로 지급"), ["STORE_CREDIT"]);

  // Ordinary checkout copy stays clean.
  assert.deepEqual(extractCheckoutRiskWarnings("Total due $129.00 — Card ending in 4242"), []);
  // Existing codes still work.
  assert.deepEqual(extractCheckoutRiskWarnings("No refunds, 환불 불가, auto-renews"), ["AUTO_RENEWAL", "NON_REFUNDABLE"]);
  // Unknown codes passed in riskWarnings are not trusted verbatim.
  assert.deepEqual(extractCheckoutRiskWarnings({ riskWarnings: ["RETURN_WINDOW", "EVIL_CODE"] }), ["RETURN_WINDOW"]);
});

test("issue #199: HHP-PAGE-V1 digest stays byte-identical when riskWarnings is absent or empty", () => {
  const base = {
    origin: "https://shop.example",
    pathname: "/checkout",
    title: "Shop Checkout",
    heading: "Order Summary",
    visibleAmounts: ["$129.00"],
    primaryButtons: ["Pay $129.00"],
    formActions: ["https://shop.example/pay"],
  };
  const legacyCanonical = JSON.stringify(normalizePageStateSnapshot(base));
  const legacyDigest = computePageStateDigest(base);

  const withEmpty = normalizePageStateSnapshot({ ...base, riskWarnings: [] });
  assert.deepEqual(withEmpty, normalizePageStateSnapshot(base));
  assert.equal(Object.hasOwn(withEmpty, "riskWarnings"), false);
  assert.equal(JSON.stringify(withEmpty), legacyCanonical);
  assert.equal(computePageStateDigest({ ...base, riskWarnings: [] }), legacyDigest);

  // Absent/empty arrays in any order normalize identically.
  assert.equal(
    computePageStateDigest({ ...base, riskWarnings: [] }),
    computePageStateDigest({ ...base }),
  );

  // Non-empty riskWarnings add the key (digest intentionally changes).
  const warned = normalizePageStateSnapshot({ ...base, riskWarnings: ["final_sale", "return_window"] });
  assert.deepEqual(warned.riskWarnings, ["FINAL_SALE", "RETURN_WINDOW"]);
  assert.notEqual(computePageStateDigest(warned), legacyDigest);
});

function makeFakeElement(tagName, { className = "", tiaraMasked = false, hidden = false, innerText = "", parentElement = undefined } = {}) {
  return {
    nodeType: 1,
    tagName,
    className,
    hidden,
    dataset: tiaraMasked ? { tiaraMasked: "1" } : {},
    innerText,
    textContent: innerText,
    parentElement,
    getAttribute: (k) => (k === "type" && tagName === "INPUT" ? "" : ""),
  };
}

function makeCheckoutFakeDoc({ visibleTexts = [], secretNodes = [] }) {
  const h1 = makeFakeElement("H1", { innerText: "Order Summary" });
  const payBtn = makeFakeElement("BUTTON", { innerText: "Pay $129.00" });
  const nodes = [
    ...visibleTexts.map((t) => ({ parentElement: makeFakeElement(t.tagName, { innerText: t.text }), nodeValue: t.text })),
    ...secretNodes,
  ];
  return {
    title: "Northwind Supply — Checkout",
    body: {},
    querySelectorAll(sel) {
      if (sel === "h1, h2") return [h1];
      if (sel.includes("button")) return [payBtn];
      if (sel === "form") return [{ getAttribute: () => "/checkout/submit?token=CANARY_CSRF" }];
      return [];
    },
    createTreeWalker() {
      let idx = -1;
      return { nextNode() { idx += 1; return idx < nodes.length ? nodes[idx] : null; } };
    },
  };
}

function makeFakeSandbox(doc, { origin = "https://shop.example", pathname = "/checkout" } = {}) {
  return {
    window: { getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1" }) },
    document: doc,
    location: { origin, pathname },
    NodeFilter: { SHOW_TEXT: 4 },
    URL,
  };
}

test("issue #199: ChromeCdpNode.capturePageState extracts DOM riskWarnings while skipping script/style/secret nodes", async () => {
  const canaryPassword = "CANARY_SECRET_PASSWORD_99";
  const canaryScript = "CANARY_SCRIPT_FINAL_SALE";
  const canaryMasked = "CANARY_MASKED_30-DAY RETURN";

  const doc = makeCheckoutFakeDoc({
    visibleTexts: [
      { tagName: "P", text: "Final sale — this item cannot be returned." },
      { tagName: "P", text: "30-day return window on unworn items." },
      { tagName: "SPAN", text: "Exchange only" },
      { tagName: "SPAN", text: "Total $129.00" },
    ],
    secretNodes: [
      { parentElement: makeFakeElement("SCRIPT"), nodeValue: `var x = "${canaryScript}";` },
      { parentElement: makeFakeElement("STYLE"), nodeValue: ".x{}" },
      {
        parentElement: makeFakeElement("SPAN", { className: "otp-field" }),
        nodeValue: `${canaryPassword} final sale`,
      },
      {
        parentElement: makeFakeElement("SPAN", { tiaraMasked: true }),
        nodeValue: `${canaryMasked} store credit only $999.99`,
      },
      {
        parentElement: makeFakeElement("SPAN", { parentElement: makeFakeElement("DIV", { tiaraMasked: true }) }),
        nodeValue: "nested masked CANARY_NESTED 30-day return",
      },
    ],
  });

  const sandbox = makeFakeSandbox(doc);
  const node = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:9222" });
  node.sendCommand = async (_wsUrl, method, params) => {
    assert.equal(method, "Runtime.evaluate");
    return { result: { value: vm.runInNewContext(params.expression, sandbox) } };
  };

  const res = await node.capturePageState("ws://127.0.0.1:9222/devtools/page/1", "https://shop.example");
  assert.equal(res.captured, true);
  assert.equal(res.originMismatch, false);
  assert.deepEqual(res.snapshot.riskWarnings, ["EXCHANGE_ONLY", "FINAL_SALE", "RETURN_WINDOW"]);
  assert.deepEqual(res.snapshot.visibleAmounts, ["$129.00"]);
  const serialized = JSON.stringify(res.snapshot);
  assert.equal(serialized.includes(canaryPassword), false);
  assert.equal(serialized.includes(canaryMasked), false);
  assert.equal(serialized.includes("CANARY_NESTED"), false);
  assert.equal(serialized.includes("CANARY_CSRF"), false);
  // "$999.99" and "store credit" lived only inside masked nodes, so they must not surface.
  assert.equal(serialized.includes("$999.99"), false);
  assert.equal(serialized.includes("STORE_CREDIT"), false);
  assert.equal(serialized.includes(canaryScript), false);

  // Clean checkout DOM omits the riskWarnings key entirely so the digest stays byte-identical.
  const cleanDoc = makeCheckoutFakeDoc({ visibleTexts: [{ tagName: "P", text: "Total $129.00" }] });
  const cleanSandbox = makeFakeSandbox(cleanDoc);
  node.sendCommand = async (_wsUrl, _method, params) => ({
    result: { value: vm.runInNewContext(params.expression, cleanSandbox) },
  });
  const clean = await node.capturePageState("ws://127.0.0.1:9222/devtools/page/1", "https://shop.example");
  assert.equal(clean.captured, true);
  assert.equal(Object.hasOwn(clean.snapshot, "riskWarnings"), false);
});

test("issue #199: MV3 background.js capture_page_state extracts DOM riskWarnings and never leaks secrets", async () => {
  const source = fs.readFileSync(BG_PATH, "utf8");
  const canaryPassword = "CANARY_SECRET_PASSWORD_99";
  const canaryMasked = "CANARY_MASKED_77";

  const doc = makeCheckoutFakeDoc({
    visibleTexts: [
      { tagName: "P", text: "Final sale" },
      { tagName: "P", text: "Return within 30 days" },
      { tagName: "P", text: "교환만 가능" },
      { tagName: "SPAN", text: "Total due: $129.00" },
    ],
    secretNodes: [
      { parentElement: makeFakeElement("SCRIPT"), nodeValue: "auto-renew store credit only" },
      { parentElement: makeFakeElement("STYLE"), nodeValue: "/* 30-day return */" },
      { parentElement: makeFakeElement("INPUT"), nodeValue: `${canaryPassword} final sale` },
      { parentElement: makeFakeElement("SPAN", { tiaraMasked: true }), nodeValue: `${canaryMasked} store credit only` },
    ],
  });

  const responses = [];
  let onMessageListener = null;
  const sandbox = {
    URL,
    Set,
    Array,
    String,
    Number,
    Boolean,
    Object,
    RegExp,
    window: { getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1" }) },
    document: doc,
    location: { origin: "https://shop.example", pathname: "/checkout" },
    NodeFilter: { SHOW_TEXT: 4 },
    setTimeout,
    clearTimeout,
    chrome: {
      runtime: {
        connectNative: () => ({
          onMessage: { addListener: (fn) => { onMessageListener = fn; } },
          onDisconnect: { addListener: () => {} },
          postMessage: (msg) => responses.push(msg),
        }),
        onInstalled: { addListener: (fn) => fn() },
        onStartup: { addListener: () => {} },
      },
      tabs: {
        query: async () => [{ id: 7, url: "https://shop.example/checkout?tok=CANARY_URL", active: true }],
        get: async () => ({ id: 7, url: "https://shop.example/checkout?tok=CANARY_URL", active: true }),
      },
      scripting: {
        executeScript: async ({ func, args }) => [{ result: func(...args) }],
      },
    },
  };
  vm.runInNewContext(source, sandbox);

  onMessageListener({ type: "capture_page_state", requestId: "req-199", tabId: 7, origin: "https://shop.example" });
  for (let i = 0; i < 40 && responses.length < 1; i += 1) {
    await new Promise((r) => setTimeout(r, 10));
  }
  const res = responses[0];
  assert.equal(res.captured, true);
  assert.equal(res.originMismatch, false);
  assert.deepEqual(res.snapshot.riskWarnings, ["EXCHANGE_ONLY", "FINAL_SALE", "RETURN_WINDOW"]);
  assert.deepEqual(res.snapshot.visibleAmounts, ["$129.00"]);
  const serialized = JSON.stringify(res.snapshot);
  assert.equal(serialized.includes(canaryPassword), false);
  assert.equal(serialized.includes(canaryMasked), false);
  assert.equal(serialized.includes("CANARY_URL"), false);
  assert.equal(serialized.includes("STORE_CREDIT"), false);
  assert.equal(serialized.includes("AUTO_RENEWAL"), false);

  // No visible risk text -> key omitted (digest stays byte-identical).
  doc.createTreeWalker = () => {
    const nodes = [{ parentElement: makeFakeElement("SPAN", { innerText: "Total $10" }), nodeValue: "Total $10" }];
    let idx = -1;
    return { nextNode() { idx += 1; return idx < nodes.length ? nodes[idx] : null; } };
  };
  onMessageListener({ type: "capture_page_state", requestId: "req-199b", tabId: 7, origin: "https://shop.example" });
  for (let i = 0; i < 40 && responses.length < 2; i += 1) {
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.equal(Object.hasOwn(responses[1].snapshot, "riskWarnings"), false);
});

test("issue #199: Pocket Inbox PAUSED_FOR_HUMAN card renders escaped riskWarnings prominently", () => {
  const html = fs.readFileSync(UI_PATH, "utf8");

  // The PAUSED_FOR_HUMAN card calls the risk-terms renderer right under its title.
  assert.ok(html.includes("${renderRiskTermsHtml(ticket)}"));
  const pausedIdx = html.indexOf('} else if (ticket.status === "PAUSED_FOR_HUMAN") {');
  const renderCallIdx = html.indexOf("${renderRiskTermsHtml(ticket)}", pausedIdx);
  assert.ok(pausedIdx > 0 && renderCallIdx > pausedIdx);
  assert.ok(html.includes("function renderRiskTermsHtml(ticket)"));
  assert.ok(html.includes("Array.isArray(ticket?.riskWarnings)"));
  assert.ok(html.includes("escapeHtml(riskWarningLabel(w))"));
  assert.equal(html.includes("escapeHtml(w)"), false, "raw enum codes must not be interpolated next to human labels");
  assert.ok(html.includes(".risk-terms {"));
  assert.ok(html.includes(".risk-term-chip {"));

  // Execute the actual helper extracted from index.html against untrusted warning codes.
  const start = html.indexOf("const RISK_WARNING_LABELS = {");
  const end = html.indexOf("function humanizeTicketSummary(ticket)");
  assert.ok(start > 0 && end > start);
  const snippet = html.slice(start, end);
  const escapeHtml = (t) =>
    String(t ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  const ctx = vm.createContext({ escapeHtml });
  vm.runInContext(snippet, ctx);
  const rendered = vm.runInContext(
    'renderRiskTermsHtml({ riskWarnings: ["final_sale", "RETURN_WINDOW", "<img src=x>"] })',
    ctx,
  );
  assert.ok(rendered.includes("Before you approve"));
  assert.ok(rendered.includes("Final sale"));
  assert.ok(rendered.includes("Return window"));
  assert.ok(rendered.includes("risk-term-chip"));
  // Human-readable chips replace duplicated ALL-CAPS enum codes.
  assert.equal(rendered.includes("FINAL_SALE"), false);
  assert.equal(rendered.includes("RETURN_WINDOW"), false);
  assert.equal(rendered.includes("<img"), false);
  assert.ok(rendered.includes("&lt;img src=x&gt;"));
  // Checkout-page provenance only appears when the page snapshot carried warnings.
  assert.ok(rendered.includes("from request terms"));
  const renderedFromPage = vm.runInContext(
    'renderRiskTermsHtml({ riskWarnings: ["final_sale"], pageState: { riskWarnings: ["FINAL_SALE"] } })',
    ctx,
  );
  assert.ok(renderedFromPage.includes("from checkout page"));
  // Cards without riskWarnings render nothing extra.
  assert.equal(vm.runInContext("renderRiskTermsHtml({ riskWarnings: [] })", ctx), "");
  assert.equal(vm.runInContext("renderRiskTermsHtml({})", ctx), "");
  assert.equal(vm.runInContext("renderRiskTermsHtml(null)", ctx), "");
});
