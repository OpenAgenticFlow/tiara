/**
 * Local HTTP mock checkout page + a tiny page-state capture node for the
 * DOM_STATE_DRIFT demo.
 *
 * What is real here
 * -----------------
 * - The checkout page is a real HTTP server on 127.0.0.1 and is fetched with a
 *   real HTTP request on every capture (no hard-coded snapshot fixtures).
 * - Risk warning codes are extracted with OpenTiara's real
 *   `extractCheckoutRiskWarnings()` (src/core/binding.mjs), the same function
 *   the Chrome extension capture path uses.
 * - The returned snapshot fills the same fields the Chrome extension fills for
 *   the `HHP-PAGE-V1` page-state digest: origin, pathname, title, heading,
 *   visibleAmounts, primaryButtons, formActions, riskWarnings.
 *
 * What stands in for the browser
 * ------------------------------
 * Real OpenTiara reads the live page through the Chrome CDP sidecar or the MV3
 * extension. This demo replaces only that capture step with an HTTP fetch +
 * HTML parse of the local page; HandoffQueue, approval binding, digest
 * computation, drift blocking and receipt projection are the real code paths.
 */

import http from "node:http";
import { extractCheckoutRiskWarnings } from "../../src/core/binding.mjs";
import { SimulatorNode } from "../../src/nodes/simulator.mjs";

export const STORE_NAME = "Northwind Supply";

export const CLEAN_CHECKOUT = Object.freeze({
  store: STORE_NAME,
  item: "Trail Runner Jacket",
  quantity: 1,
  fee: null,
  total: "$129.00",
  terms: "Returns accepted within 30 days.",
});

export const DRIFTED_CHECKOUT = Object.freeze({
  store: STORE_NAME,
  item: "Trail Runner Jacket",
  quantity: 1,
  fee: null,
  total: "$199.00",
  terms: "Final Sale — no returns or refunds.",
});

function escapeHtml(text) {
  return String(text)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function renderCheckoutHtml(state) {
  const store = escapeHtml(state.store || state.storeName || STORE_NAME);
  const item = escapeHtml(state.item || "Trail Runner Jacket");
  const quantity = escapeHtml(String(state.quantity ?? 1));
  const feeLine = state.fee ? `\n    <p class="fee">Service fee ${escapeHtml(state.fee)}</p>` : "";
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>${store} — Checkout</title>
</head>
<body>
  <header><span class="store">${store}</span></header>
  <main>
    <h1>Order Summary — ${item} × ${quantity}</h1>
    <p class="item">${item} × ${quantity}</p>${feeLine}
    <p class="total-label">Total due</p>
    <p id="grand-total" class="total">${escapeHtml(state.total)}</p>
    <p class="terms">${escapeHtml(state.terms)}</p>
    <form action="/orders/submit" method="post">
      <button type="submit">Place Order</button>
    </form>
  </main>
</body>
</html>
`;
}

function decodeEntities(text) {
  return String(text)
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/\s+/g, " ")
    .trim();
}

function stripTags(html) {
  return decodeEntities(String(html).replace(/<[^>]*>/g, " "));
}

function firstMatch(html, regex) {
  const m = html.match(regex);
  return m ? stripTags(m[1]) : "";
}

/**
 * Extracts the non-secret HHP-PAGE-V1 snapshot fields from checkout HTML.
 * @param {string} html
 * @param {string} origin
 * @returns {object}
 */
export function extractCheckoutSnapshot(html, origin) {
  const source = String(html || "");
  const visibleText = stripTags(
    source
      .replace(/<script[\s\S]*?<\/script>/gi, " ")
      .replace(/<style[\s\S]*?<\/style>/gi, " "),
  );
  const title = firstMatch(source, /<title[^>]*>([\s\S]*?)<\/title>/i);
  const heading = firstMatch(source, /<h1[^>]*>([\s\S]*?)<\/h1>/i);
  const visibleAmounts = Array.from(
    new Set(visibleText.match(/(?:[$€£¥₩]\s?\d[\d,.]*|\b\d[\d,.]*\s?(?:USD|EUR|GBP|KRW|JPY)\b)/g) || []),
  );
  const primaryButtons = Array.from(
    new Set(
      (source.match(/<button[^>]*>([\s\S]*?)<\/button>/gi) || [])
        .map(stripTags)
        .filter(Boolean),
    ),
  );
  const formActions = Array.from(
    new Set(
      (source.match(/<form[^>]*\saction=["']([^"']+)["'][^>]*>/gi) || [])
        .map((tag) => tag.match(/\saction=["']([^"']+)["']/i)?.[1])
        .filter(Boolean)
        .map((action) => {
          try {
            return new URL(action, origin).toString();
          } catch {
            return action;
          }
        }),
    ),
  );
  const riskWarnings = extractCheckoutRiskWarnings(visibleText);
  const snapshot = {
    origin,
    pathname: new URL(origin).pathname || "/",
    title,
    heading,
    visibleAmounts,
    primaryButtons,
    formActions,
  };
  if (riskWarnings.length > 0) snapshot.riskWarnings = riskWarnings;
  return snapshot;
}

/**
 * Starts the local mock checkout store on an ephemeral loopback port.
 * @returns {Promise<{ origin: string, url: string, setState: (state: object) => void, getState: () => object, close: () => Promise<void> }>}
 */
export async function startMockCheckoutServer() {
  let state = { ...CLEAN_CHECKOUT };
  const server = http.createServer((req, res) => {
    const requestUrl = new URL(req.url || "/", "http://127.0.0.1");
    if (req.method === "GET" && (requestUrl.pathname === "/" || requestUrl.pathname === "/checkout")) {
      const body = renderCheckoutHtml(state);
      res.writeHead(200, {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "no-store",
        connection: "close",
      });
      res.end(body);
      return;
    }
    if (req.method === "POST" && requestUrl.pathname === "/orders/submit") {
      res.writeHead(200, { "content-type": "application/json", connection: "close" });
      res.end(JSON.stringify({ ok: true, orderId: "ORD-2027-0001", total: state.total }));
      return;
    }
    res.writeHead(404, { "content-type": "text/plain", connection: "close" });
    res.end("not found");
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const address = server.address();
  const origin = `http://127.0.0.1:${address.port}`;

  return {
    origin,
    url: `${origin}/`,
    setState(next) {
      state = { ...state, ...next };
    },
    getState() {
      return { ...state };
    },
    async close() {
      server.closeAllConnections?.();
      await new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

/**
 * Capture node passed to HandoffQueue as `simulatorNode`. It performs a real
 * HTTP GET against the local checkout page and parses the live HTML; viewport
 * rendering is delegated to the real SimulatorNode.
 */
export class HttpCheckoutCaptureNode {
  #origin;
  #renderer;
  #captureCount = 0;

  constructor({ origin }) {
    this.#origin = origin;
    this.#renderer = new SimulatorNode();
  }

  get captureCount() {
    return this.#captureCount;
  }

  async capturePageState({ origin } = {}) {
    const target = origin || this.#origin;
    let expectedOrigin;
    let targetUrl;
    try {
      expectedOrigin = new URL(this.#origin).origin;
      targetUrl = new URL(target).toString();
    } catch {
      return { captured: false, originMismatch: false, snapshot: null };
    }
    let res;
    try {
      res = await fetch(targetUrl, { headers: { accept: "text/html" }, redirect: "manual" });
    } catch {
      return { captured: false, originMismatch: false, snapshot: null };
    }
    const finalOrigin = (() => {
      try {
        return new URL(res.url || targetUrl).origin;
      } catch {
        return expectedOrigin;
      }
    })();
    if (finalOrigin !== expectedOrigin) {
      return { captured: false, originMismatch: true, snapshot: null };
    }
    if (!res.ok) {
      return { captured: false, originMismatch: false, snapshot: null };
    }
    const html = await res.text();
    this.#captureCount += 1;
    return {
      captured: true,
      originMismatch: false,
      snapshot: extractCheckoutSnapshot(html, expectedOrigin),
    };
  }

  renderViewportDataUri(args) {
    return this.#renderer.renderViewportDataUri(args);
  }
}
