import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";
import { fileURLToPath } from "node:url";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import { loadWorkflowsFromDir } from "../src/core/yaml.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_PATH = path.resolve(__dirname, "../src/web/index.html");
const WORKFLOWS_DIR = path.resolve(__dirname, "../workflows");

function loadApprovalCardV3Helpers() {
  const html = fs.readFileSync(UI_PATH, "utf8");
  const start = html.indexOf("const AGENT_ICON_SLUGS = new Set([");
  const end = html.indexOf("function renderInbox()", start);
  assert.ok(start > 0 && end > start, "Expected v3 approval card helpers in src/web/index.html");
  const snippet = html.slice(start, end);
  const escapeHtml = (t) =>
    String(t ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  const ctx = vm.createContext({ escapeHtml, URL, Intl });
  vm.runInContext(snippet, ctx);
  return { html, ctx };
}

test("v3 approval card markup: calm header, hero, terms chips, trust row, details and matte actions", () => {
  const html = fs.readFileSync(UI_PATH, "utf8");

  assert.ok(html.includes(".ticket-card.approval-card-v3"));
  assert.ok(html.includes("approval-card-v3\""));
  assert.ok(html.includes("appr-head"));
  assert.ok(html.includes("appr-brand-logo"));
  assert.ok(html.includes("src=\"/assets/opentiara-icon.png\""));
  assert.ok(html.includes("/assets/agents/"));
  assert.ok(html.includes("appr-agent"));
  assert.ok(html.includes("appr-hero"));
  assert.ok(html.includes("appr-merchant-row"));
  assert.ok(html.includes("appr-amount"));
  assert.ok(html.includes("appr-summary"));
  assert.ok(html.includes("renderRiskTermsHtml(ticket)"));
  assert.ok(html.includes("renderApprovalIsolationHtml(ticket)"));
  assert.ok(html.includes("<details class=\"appr-details\">"));
  assert.ok(html.includes("<summary class=\"appr-details-summary\">"));
  assert.ok(html.includes("Technical details"));
  assert.ok(html.includes("appr-details-hash"));
  assert.ok(html.includes("appr-btn appr-btn-approve"));
  assert.ok(html.includes("appr-btn appr-btn-decline"));
  assert.ok(html.includes("data-h-approve=\"${safeId}\""));
  assert.ok(html.includes("data-h-reject=\"${safeId}\""));
  assert.ok(html.includes("Approval preview"));
  // Old debug-dump markup is gone from the approval flow.
  assert.equal(html.includes("risk-term-code"), false);
  assert.equal(html.includes('class="btn btn-primary" data-h-approve='), false);
  assert.equal(html.includes('class="btn btn-danger" data-h-reject='), false);
});

test("v3 approval card helpers: amounts, merchant, agent icons, digests, and truthful vault isolation", () => {
  const { ctx } = loadApprovalCardV3Helpers();
  const ev = (expr) => vm.runInContext(expr, ctx);

  // Amount + currency formatting (boundParams first, then pageState.visibleAmounts).
  const usd = ev('resolveApprovalAmount({ boundParams: { amount: 129, currency: "USD" } })');
  assert.equal(usd.display, "$129.00");
  assert.equal(usd.code, "USD");
  const fromPage = ev('resolveApprovalAmount({ pageState: { visibleAmounts: ["$129.00"] } })');
  assert.equal(fromPage.display, "$129.00");
  assert.equal(fromPage.code, "USD");
  const krw = ev('resolveApprovalAmount({ boundParams: { amount: 199000, currency: "KRW" } })');
  assert.equal(krw.display, "₩199,000");
  assert.equal(krw.code, "KRW");
  assert.equal(ev('resolveApprovalAmount({ summary: "Send a draft email" })'), null);
  // requestedSchema definitions are not treated as the transaction amount.
  assert.equal(
    ev('resolveApprovalAmount({ boundParams: { requestedSchema: { properties: { value: { default: 999 } } } } })'),
    null,
  );

  // Merchant labels: bound params, then cleaned page title, generic titles ignored.
  assert.equal(ev('pickMerchantName({ pageState: { title: "Northwind Supply — Checkout" } })'), "Northwind Supply");
  assert.equal(
    ev('pickMerchantName({ boundParams: { merchant_name: "Northwind Supply" }, pageState: { title: "Other — Checkout" } })'),
    "Northwind Supply",
  );
  assert.equal(ev('pickMerchantName({ pageState: { title: "Shop Checkout", heading: "Order Summary" } })'), "");

  // Agent pills only load known repo SVGs and escape unknown agent labels.
  const claude = ev('renderAgentPillHtml("claude-code")');
  assert.ok(claude.includes('src="/assets/agents/claude-code.svg"'));
  const unknown = ev('renderAgentPillHtml("browser-use")');
  assert.equal(unknown.includes("<img"), false);
  assert.ok(unknown.includes("browser-use"));
  const evilAgent = ev('renderAgentPillHtml("<img src=x>")');
  assert.equal(evilAgent.includes("<img src=x>"), false);
  assert.ok(evilAgent.includes("&lt;img src=x&gt;"));

  // Trust row adapts to the real secret/vault state — never claims a vault/card for plain approvals.
  const card = ev('renderApprovalIsolationHtml({ kind: "approval", boundParams: { vault_ref: "opentiara/cards/visa-4242" } })');
  assert.ok(card.includes("Card kept in local vault"));
  assert.ok(card.includes("0 B to model"));
  const secret = ev('renderApprovalIsolationHtml({ kind: "approval", boundParams: { vault_ref: "opentiara/portal-password" } })');
  assert.ok(secret.includes("Secret kept in local vault"));
  assert.equal(secret.includes("Card kept"), false);
  const totp = ev('renderApprovalIsolationHtml({ kind: "blind_totp", vaultRef: "keychain:github" })');
  assert.ok(totp.includes("TOTP secret kept in local vault"));
  const plain = ev('renderApprovalIsolationHtml({ kind: "approval", action: "send_email", summary: "Send the drafted email" })');
  assert.ok(plain.includes("No secret in this request"));
  assert.ok(plain.includes("0 B to model"));
  assert.equal(plain.includes("local vault"), false);
  assert.equal(plain.includes("Card kept"), false);

  // Short sha256 label for the collapsed Technical details row.
  assert.equal(
    ev('shortDigestLabel("sha256:9b2e4c1f0a7d3e55b8c2f19a6d4e70c3a5b8d1f2e6c9a0b4d7f1e3c5a8b2d83b")'),
    "sha256:9b2e…d83b",
  );
  assert.equal(ev('shortDigestLabel("")'), "");
});

test("agent SVG assets are served for the Pocket Inbox card and path traversal is rejected", async () => {
  const workflows = loadWorkflowsFromDir(WORKFLOWS_DIR);
  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:9222" });
  const orchestrator = new TiaraOrchestrator({
    workflows,
    vault,
    simulatorNode,
    chromeCdpNode,
    stepDelayMs: 10,
  });
  const serverObj = createTiaraServer({
    orchestrator,
    vault,
    chromeCdpNode,
    host: "127.0.0.1",
    port: 0,
    token: "test-approval-v3-token",
  });
  const addr = await serverObj.start();
  const baseUrl = `http://${addr.host}:${addr.port}`;
  try {
    const ok = await fetch(`${baseUrl}/assets/agents/claude-code.svg`);
    assert.equal(ok.status, 200);
    assert.match(ok.headers.get("content-type") || "", /image\/svg\+xml/);
    const svg = await ok.text();
    assert.ok(svg.includes("<svg"));

    const icon = await fetch(`${baseUrl}/assets/opentiara-icon.png`);
    assert.equal(icon.status, 200);
    assert.match(icon.headers.get("content-type") || "", /image\/png/);

    const missing = await fetch(`${baseUrl}/assets/agents/not-an-agent.svg`);
    assert.equal(missing.status, 404);
    const upper = await fetch(`${baseUrl}/assets/agents/CLAUDE-CODE.SVG`);
    assert.equal(upper.status, 404);
    const traversal = await fetch(`${baseUrl}/assets/agents/..%2F..%2Fpackage.json`);
    assert.equal(traversal.status, 404);
    const nested = await fetch(`${baseUrl}/assets/agents/sub/claude-code.svg`);
    assert.equal(nested.status, 404);
  } finally {
    await serverObj.stop();
  }
});
