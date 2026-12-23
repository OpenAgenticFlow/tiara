import { normalizePageStateSnapshot } from "../core/binding.mjs";

function escapeXml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

const SCENE_URLS = {
  hotel: "https://booking.example.com/kyoto-grand/modify",
  pdf_upload: "https://portal.resident.example/documents/upload",
  budget_gmail: "https://mail.google.com/mail/u/0/#compose",
  clinic_takeover: "https://citycare.clinic.example/booking/select-slot",
  passkey_turnstile: "https://account.cloud.example/verify-human",
};

const CLINIC_SLOTS = [
  { label: "Thu 10:30 AM", xMin: 0.22, xMax: 0.45, yMin: 0.5, yMax: 0.68, xBox: 244, wBox: 200 },
  { label: "Thu 2:00 PM", xMin: 0.46, xMax: 0.69, yMin: 0.5, yMax: 0.68, xBox: 464, wBox: 200 },
  { label: "Fri 9:15 AM", xMin: 0.7, xMax: 0.94, yMin: 0.5, yMax: 0.68, xBox: 684, wBox: 200 },
];

/**
 * Layer 4 Built-in Local Simulator Node.
 * Generates editorial light-paper MacBook Chrome/Finder viewport SVGs aligned with
 * OpenTiara's Clean Light Paper design system and provides deterministic hooks
 * for blind OTP injection and phone Touch Takeover clicks.
 */
export class SimulatorNode {
  #onBlindSecretForTest = null;
  #onReadDomTextForTest = null;
  #pageStateFixtures = new Map();

  constructor({ onBlindSecretForTest = null, onReadDomTextForTest = null } = {}) {
    this.#onBlindSecretForTest = onBlindSecretForTest;
    this.#onReadDomTextForTest = onReadDomTextForTest;
  }

  setBlindSecretHookForTest(fn) {
    this.#onBlindSecretForTest = fn;
  }

  setReadDomTextHookForTest(fn) {
    this.#onReadDomTextForTest = fn;
  }

  setPageStateFixture(origin, snapshot) {
    const raw = String(origin || "").trim();
    const key = raw === "*"
      ? "*"
      : (() => {
          try {
            return new URL(raw).origin.toLowerCase();
          } catch {
            return raw.toLowerCase();
          }
        })();
    if (!key) return;
    if (snapshot === null || snapshot === undefined) {
      this.#pageStateFixtures.delete(key);
    } else {
      this.#pageStateFixtures.set(key, normalizePageStateSnapshot({ origin: key === "*" ? "" : key, ...snapshot }));
    }
  }

  async capturePageState({ origin = "" } = {}) {
    let key = "";
    try {
      key = origin ? new URL(String(origin)).origin.toLowerCase() : "";
    } catch {
      key = String(origin || "").trim().toLowerCase();
    }
    const fixture = (key && this.#pageStateFixtures.get(key)) || this.#pageStateFixtures.get("*");
    if (!fixture) return null;
    return {
      captured: true,
      originMismatch: false,
      snapshot: structuredClone(fixture),
    };
  }

  async readDomText({ selector, origin } = {}) {
    if (typeof selector !== "string" || selector.trim().length === 0) {
      return { found: false, originMismatch: false, text: "", selector: "" };
    }
    const trimmed = selector.trim();
    if (
      /(?:password|passcode|passwd|pwd|otp|totp|one-time-code|2fa|mfa|\bpin\b|cvv|cvc|cc-|secret|token|authcode|verify-?code)/i.test(
        trimmed,
      ) ||
      /(?:^|[\s>+~,(])(?:input|textarea|select|option|script|style|noscript)\b/i.test(trimmed) ||
      /contenteditable/i.test(trimmed)
    ) {
      return { found: false, originMismatch: false, forbidden: true, text: "", selector: trimmed };
    }
    if (typeof this.#onReadDomTextForTest === "function") {
      return this.#onReadDomTextForTest({ selector: trimmed, origin });
    }
    return { found: false, originMismatch: false, text: "", selector: trimmed };
  }

  async injectBlindSecret({ selector, origin, code }) {
    if (typeof this.#onBlindSecretForTest === "function") {
      await this.#onBlindSecretForTest({ selector, origin, code });
    }
    return {
      injected: true,
      selector,
      maskedLength: String(code ?? "").length,
    };
  }

  async clickAt({ x, y, scene }) {
    const nx = Number(x);
    const ny = Number(y);
    let label = `MacBook Tap (${Math.round(nx * 100)}%, ${Math.round(ny * 100)}%)`;

    if (scene === "clinic_takeover") {
      const hit = CLINIC_SLOTS.find(
        (slot) => nx >= slot.xMin && nx <= slot.xMax && ny >= slot.yMin && ny <= slot.yMax,
      );
      label = hit ? hit.label : "Thu 10:30 AM";
    } else if (scene === "passkey_turnstile") {
      label = "Verify Human (Turnstile / Passkey)";
    }

    return {
      clicked: true,
      x: nx,
      y: ny,
      label,
    };
  }

  async dragAt({ x1, y1, x2, y2, scene }) {
    const nx1 = Number(x1);
    const ny1 = Number(y1);
    const nx2 = Number(x2);
    const ny2 = Number(y2);
    const label = `MacBook Drag (${Math.round(nx1 * 100)}%, ${Math.round(ny1 * 100)}%) → (${Math.round(nx2 * 100)}%, ${Math.round(ny2 * 100)}%)`;
    return {
      dragged: true,
      x1: nx1,
      y1: ny1,
      x2: nx2,
      y2: ny2,
      scene: scene || "clinic_takeover",
      label,
    };
  }

  renderViewportDataUri({
    scene = "hotel",
    status = "RUNNING",
    stepTitle = "",
    otpMasked = null,
    selectedSlot = null,
    cursor = null,
    hitlTitle = null,
  }) {
    const url = SCENE_URLS[scene] || "https://127.0.0.1:7742";
    const statusColors = {
      RUNNING: { bg: "#FFFFFF", stroke: "#D1CBC0", fg: "#141413", dot: "#141413", label: "AI AGENT · 90% AUTONOMOUS" },
      AWAITING_OTP: { bg: "#ECFDF3", stroke: "#BBF7D0", fg: "#15803D", dot: "#15803D", label: "AWAITING BLIND OTP · 0 B LLM" },
      TAKEOVER: { bg: "#FEF8EC", stroke: "#F3D39C", fg: "#B45309", dot: "#D97706", label: "5S LIVE TOUCH TAKEOVER" },
      PAUSED_FOR_HUMAN: { bg: "#FEF8EC", stroke: "#F3D39C", fg: "#B45309", dot: "#D97706", label: "PAUSED_FOR_HUMAN" },
      COMPLETED: { bg: "#ECFDF3", stroke: "#BBF7D0", fg: "#15803D", dot: "#15803D", label: "COMPLETED · 0 B LEAKED" },
      REJECTED: { bg: "#FEF2F2", stroke: "#FECACA", fg: "#B91C1C", dot: "#B91C1C", label: "REJECTED BY HUMAN" },
      KILLED: { bg: "#FEF2F2", stroke: "#FECACA", fg: "#B91C1C", dot: "#B91C1C", label: "STOPPED BY KILL SWITCH" },
    };
    const badge = statusColors[status] || statusColors.RUNNING;

    const sceneBody = this.#renderSceneBody({ scene, status, otpMasked, selectedSlot, hitlTitle });
    const cursorSvg = cursor
      ? `<g>
          <circle cx="${Math.round(cursor.x * 960)}" cy="${Math.round(cursor.y * 560)}" r="26" fill="#D97706" fill-opacity="0.14" stroke="#D97706" stroke-width="2.2"/>
          <circle cx="${Math.round(cursor.x * 960)}" cy="${Math.round(cursor.y * 560)}" r="12" fill="#D97706" fill-opacity="0.28"/>
          <circle cx="${Math.round(cursor.x * 960)}" cy="${Math.round(cursor.y * 560)}" r="5" fill="#141413" stroke="#FFFFFF" stroke-width="1.5"/>
        </g>`
      : "";

    const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 560" width="960" height="560" font-family="-apple-system, BlinkMacSystemFont, 'SF Pro Text', Inter, 'Segoe UI', sans-serif">
  <defs>
    <linearGradient id="bgWall" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#ECE8DF"/>
      <stop offset="50%" stop-color="#F4F2EC"/>
      <stop offset="100%" stop-color="#E6E1D7"/>
    </linearGradient>
    <filter id="winShadow" x="-8%" y="-8%" width="116%" height="122%">
      <feDropShadow dx="0" dy="14" stdDeviation="16" flood-color="#141413" flood-opacity="0.10"/>
    </filter>
  </defs>

  <!-- Warm Editorial Linen macOS Desktop -->
  <rect width="960" height="560" fill="url(#bgWall)"/>

  <!-- Translucent macOS Menu Bar -->
  <rect width="960" height="30" fill="#FFFFFF" fill-opacity="0.92"/>
  <line x1="0" y1="30" x2="960" y2="30" stroke="#E2DDD3" stroke-width="1"/>
  <circle cx="18" cy="15" r="4.5" fill="#141413"/>
  <text x="30" y="19.5" font-size="12" font-weight="700" fill="#141413">MacBook Pro</text>
  <text x="118" y="19.5" font-size="11.5" fill="#6B665D">Chrome · Isolated Sidecar Profile</text>

  <rect x="688" y="5" width="256" height="20" rx="10" fill="${badge.bg}" stroke="${badge.stroke}" stroke-width="1"/>
  <circle cx="702" cy="15" r="3.5" fill="${badge.dot}"/>
  <text x="712" y="18.5" font-size="10" font-weight="700" font-family="ui-monospace, 'SF Mono', Menlo, monospace" fill="${badge.fg}">${escapeXml(badge.label)}</text>

  <!-- Editorial Chrome Browser Window -->
  <g filter="url(#winShadow)">
    <rect x="28" y="44" width="904" height="490" rx="14" fill="#FFFFFF" stroke="#D8D2C7" stroke-width="1.2"/>
    <!-- Chrome Toolbar -->
    <path d="M28 58 a14 14 0 0 1 14 -14 h876 a14 14 0 0 1 14 14 v34 h-904 z" fill="#FAF8F4"/>
    <circle cx="52" cy="68" r="5" fill="#E57368"/>
    <circle cx="69" cy="68" r="5" fill="#E9B949"/>
    <circle cx="86" cy="68" r="5" fill="#5CB874"/>

    <!-- Address Pill with HTTPS Padlock -->
    <rect x="116" y="55" width="582" height="26" rx="13" fill="#FFFFFF" stroke="#E2DDD3"/>
    <rect x="128" y="65" width="8" height="7" rx="1.5" fill="#15803D"/>
    <path d="M130 65 v-2 a2 2 0 0 1 4 0 v2" fill="none" stroke="#15803D" stroke-width="1.3"/>
    <text x="144" y="72" font-size="11.5" font-family="ui-monospace, 'SF Mono', Menlo, monospace" fill="#151513">${escapeXml(url)}</text>

    <!-- Blind CDP Firewall Pill -->
    <rect x="712" y="55" width="204" height="26" rx="13" fill="#ECFDF3" stroke="#BBF7D0"/>
    <circle cx="726" cy="68" r="3.5" fill="#15803D"/>
    <text x="736" y="72" font-size="10.5" font-weight="700" font-family="ui-monospace, 'SF Mono', Menlo, monospace" fill="#15803D">tiara-cdp-proxy · 0 B leak</text>
    <line x1="28" y1="92" x2="932" y2="92" stroke="#E2DDD3"/>
  </g>

  ${sceneBody}

  <!-- Bottom Step Telemetry Bar -->
  <rect x="48" y="492" width="864" height="30" rx="8" fill="#FAF8F4" stroke="#E2DDD3"/>
  <text x="64" y="511" font-size="11.5" font-weight="600" fill="#151513">Step: ${escapeXml(stepTitle || "Ready")}</text>
  <text x="896" y="511" font-size="10.5" font-family="ui-monospace, 'SF Mono', Menlo, monospace" fill="#6B665D" text-anchor="end">Local-First · E2E AES-256-GCM · Zero Cloud</text>

  ${cursorSvg}
</svg>`;

    return `data:image/svg+xml;base64,${Buffer.from(svg, "utf8").toString("base64")}`;
  }

  #renderSceneBody({ scene, status, otpMasked, selectedSlot, hitlTitle }) {
    const hitlBanner =
      status === "PAUSED_FOR_HUMAN"
        ? `<g>
            <rect x="52" y="416" width="856" height="64" rx="11" fill="#FEF8EC" stroke="#D97706" stroke-width="1.8"/>
            <rect x="52" y="416" width="6" height="64" rx="3" fill="#D97706"/>
            <text x="74" y="441" font-size="12" font-weight="700" font-family="ui-monospace, 'SF Mono', Menlo, monospace" fill="#B45309">PAUSED_FOR_HUMAN — EXPLICIT PHONE CONFIRMATION REQUIRED</text>
            <text x="74" y="463" font-size="13" font-weight="600" fill="#151513">Frozen before irreversible action: ${escapeXml(hitlTitle || "Final confirmation")}</text>
          </g>`
        : "";

    if (scene === "hotel") {
      const injected = Boolean(otpMasked);
      const digitBoxes = Array.from({ length: 6 }, (_, idx) => {
        const bx = 516 + idx * 58;
        const fill = injected ? "#ECFDF3" : "#FFFFFF";
        const stroke = injected ? "#15803D" : status === "AWAITING_OTP" ? "#D97706" : "#D1CBC0";
        const char = injected ? "•" : idx === 0 && status === "AWAITING_OTP" ? "|" : "";
        const charColor = injected ? "#15803D" : "#D97706";
        return `<g>
          <rect x="${bx}" y="276" width="48" height="52" rx="9" fill="${fill}" stroke="${stroke}" stroke-width="${injected || status === "AWAITING_OTP" ? 1.8 : 1.2}"/>
          <text x="${bx + 24}" y="310" font-size="${injected ? 24 : 18}" font-weight="700" fill="${charColor}" text-anchor="middle">${char}</text>
        </g>`;
      }).join("");

      return `
        <text x="56" y="132" font-size="11" font-weight="700" font-family="ui-monospace, 'SF Mono', Menlo, monospace" fill="#6B665D" letter-spacing="1">KYOTO GRAND HOTEL · RESERVATION PORTAL</text>
        <text x="56" y="160" font-size="22" font-weight="700" fill="#151513">Modify Stay — Booking #KG-88412</text>

        <!-- Left Reservation Card -->
        <rect x="56" y="182" width="414" height="214" rx="12" fill="#FAF8F4" stroke="#E2DDD3"/>
        <text x="76" y="210" font-size="13.5" font-weight="700" fill="#151513">Deluxe Garden Suite · 3 Nights</text>
        <line x1="76" y1="224" x2="450" y2="224" stroke="#E2DDD3"/>
        <text x="76" y="248" font-size="12.5" fill="#6B665D">Original Check-in</text>
        <text x="450" y="248" font-size="12.5" font-family="ui-monospace, Menlo, monospace" fill="#57534E" text-anchor="end">Oct 18 – Oct 21</text>
        <text x="76" y="274" font-size="12.5" fill="#6B665D">Updated Dates</text>
        <text x="450" y="274" font-size="12.5" font-weight="700" font-family="ui-monospace, Menlo, monospace" fill="#141413" text-anchor="end">Oct 20 – Oct 23</text>
        <text x="76" y="300" font-size="12.5" fill="#6B665D">Fare Difference</text>
        <text x="450" y="300" font-size="12.5" font-weight="700" font-family="ui-monospace, Menlo, monospace" fill="#15803D" text-anchor="end">$0 (Free Rebook)</text>
        <rect x="76" y="330" width="224" height="40" rx="10" fill="#141413"/>
        <text x="188" y="355" font-size="13" font-weight="700" fill="#FFFFFF" text-anchor="middle">Confirm New Dates</text>

        <!-- Right Blind 2FA Card -->
        <rect x="492" y="182" width="412" height="214" rx="12" fill="#FFFFFF" stroke="${injected ? "#15803D" : "#D1CBC0"}" stroke-width="${injected ? 1.8 : 1.2}"/>
        <rect x="492" y="182" width="412" height="4" rx="2" fill="${injected ? "#15803D" : "#D97706"}"/>
        <text x="516" y="212" font-size="11" font-weight="700" font-family="ui-monospace, 'SF Mono', Menlo, monospace" fill="${injected ? "#15803D" : "#B45309"}">${injected ? "✓ BLIND OTP INJECTED" : "● 2-STEP SMS VERIFICATION"}</text>
        <text x="516" y="236" font-size="14.5" font-weight="700" fill="#151513">tiara-vault · Scoped DOM Fill</text>
        <text x="516" y="256" font-size="11.5" font-family="ui-monospace, Menlo, monospace" fill="#6B665D">origin: https://booking.example.com</text>
        ${digitBoxes}
        <rect x="516" y="344" width="364" height="32" rx="8" fill="${injected ? "#ECFDF3" : "#FAF8F4"}" stroke="${injected ? "#BBF7D0" : "#E2DDD3"}"/>
        <text x="698" y="364" font-size="11.5" font-weight="700" font-family="ui-monospace, Menlo, monospace" fill="${injected ? "#15803D" : "#57534E"}" text-anchor="middle">${injected ? "✓ 6 digits filled directly · 0 B exposed to LLM" : "Waiting for phone SMS relay (0 B to LLM)"}</text>
        ${hitlBanner}
      `;
    }

    if (scene === "pdf_upload") {
      return `
        <text x="56" y="132" font-size="11" font-weight="700" font-family="ui-monospace, 'SF Mono', Menlo, monospace" fill="#6B665D" letter-spacing="1">HOME MACBOOK FINDER → RESIDENT PORTAL</text>
        <text x="56" y="160" font-size="21" font-weight="700" fill="#151513">Annual Lease Renewal Upload</text>

        <!-- Left MacBook Finder -->
        <rect x="56" y="182" width="292" height="214" rx="12" fill="#FAF8F4" stroke="#E2DDD3"/>
        <text x="76" y="210" font-size="12.5" font-weight="700" fill="#151513">MacBook Finder · Desktop</text>
        <rect x="76" y="226" width="252" height="48" rx="9" fill="#FFFFFF" stroke="#E2DDD3"/>
        <text x="92" y="247" font-size="12.5" font-weight="700" fill="#151513">Signed_Lease_2026.pdf</text>
        <text x="92" y="264" font-size="11" font-family="ui-monospace, Menlo, monospace" fill="#6B665D">1.4 MB · Verified local file</text>
        <rect x="76" y="284" width="252" height="48" rx="9" fill="#FFFFFF" stroke="#E2DDD3"/>
        <text x="92" y="305" font-size="12.5" font-weight="700" fill="#151513">Paystub_March.pdf</text>
        <text x="92" y="322" font-size="11" font-family="ui-monospace, Menlo, monospace" fill="#6B665D">420 KB · Verified local file</text>
        <rect x="76" y="346" width="252" height="30" rx="8" fill="#ECFDF3" stroke="#BBF7D0"/>
        <text x="202" y="365" font-size="11" font-weight="700" font-family="ui-monospace, Menlo, monospace" fill="#15803D" text-anchor="middle">✓ Scoped Workspace Read Only</text>

        <!-- Right Portal Upload -->
        <rect x="368" y="182" width="536" height="214" rx="12" fill="#FFFFFF" stroke="#D1CBC0"/>
        <text x="392" y="212" font-size="15" font-weight="700" fill="#151513">Resident Portal · Required Attachments (2/2)</text>
        <rect x="392" y="228" width="488" height="92" rx="10" fill="#FAF8F4" stroke="#D1CBC0" stroke-dasharray="5 4"/>
        <text x="412" y="256" font-size="12.5" font-weight="600" fill="#151513">1. Signed_Lease_2026.pdf</text>
        <text x="860" y="256" font-size="11.5" font-weight="700" font-family="ui-monospace, Menlo, monospace" fill="#15803D" text-anchor="end">Uploaded 100%</text>
        <rect x="412" y="264" width="448" height="5" rx="2.5" fill="#15803D"/>
        <text x="412" y="294" font-size="12.5" font-weight="600" fill="#151513">2. Paystub_March.pdf</text>
        <text x="860" y="294" font-size="11.5" font-weight="700" font-family="ui-monospace, Menlo, monospace" fill="#15803D" text-anchor="end">Uploaded 100%</text>
        <rect x="412" y="302" width="448" height="5" rx="2.5" fill="#15803D"/>
        <rect x="392" y="336" width="236" height="40" rx="10" fill="#141413"/>
        <text x="510" y="361" font-size="13" font-weight="700" fill="#FFFFFF" text-anchor="middle">Submit Final Documents</text>
        ${hitlBanner}
      `;
    }

    if (scene === "budget_gmail") {
      return `
        <text x="56" y="132" font-size="11" font-weight="700" font-family="ui-monospace, 'SF Mono', Menlo, monospace" fill="#6B665D" letter-spacing="1">LOCAL SPREADSHEET → GMAIL SEND GUARD</text>
        <text x="56" y="160" font-size="21" font-weight="700" fill="#151513">March Budget Update &amp; Outbound Email</text>

        <!-- Left Spreadsheet -->
        <rect x="56" y="182" width="332" height="214" rx="12" fill="#FAF8F4" stroke="#E2DDD3"/>
        <text x="76" y="210" font-size="13" font-weight="700" fill="#151513">March_Budget.xlsx</text>
        <line x1="76" y1="222" x2="368" y2="222" stroke="#E2DDD3"/>
        <text x="76" y="246" font-size="12.5" fill="#57534E">Rent &amp; Utilities</text>
        <text x="368" y="246" font-size="12.5" font-family="ui-monospace, Menlo, monospace" fill="#151513" text-anchor="end">$2,100</text>
        <text x="76" y="272" font-size="12.5" fill="#57534E">Groceries &amp; Dining</text>
        <text x="368" y="272" font-size="12.5" font-family="ui-monospace, Menlo, monospace" fill="#151513" text-anchor="end">$1,100</text>
        <rect x="68" y="284" width="308" height="30" rx="7" fill="#FEF8EC" stroke="#F3D39C"/>
        <text x="78" y="303" font-size="12" font-weight="700" fill="#B45309">Travel (Edited)</text>
        <text x="366" y="303" font-size="12" font-weight="700" font-family="ui-monospace, Menlo, monospace" fill="#B45309" text-anchor="end">$520 → $640</text>
        <line x1="76" y1="326" x2="368" y2="326" stroke="#D1CBC0"/>
        <text x="76" y="350" font-size="13.5" font-weight="700" fill="#151513">Monthly Total</text>
        <text x="368" y="350" font-size="13.5" font-weight="700" font-family="ui-monospace, Menlo, monospace" fill="#141413" text-anchor="end">$3,840</text>
        <text x="76" y="378" font-size="11" font-weight="700" font-family="ui-monospace, Menlo, monospace" fill="#15803D">✓ Exported March_Budget.pdf</text>

        <!-- Right Gmail Draft -->
        <rect x="408" y="182" width="496" height="214" rx="12" fill="#FFFFFF" stroke="#D1CBC0"/>
        <text x="430" y="210" font-size="14.5" font-weight="700" fill="#151513">Gmail · Compose Draft</text>
        <text x="430" y="234" font-size="12" font-family="ui-monospace, Menlo, monospace" fill="#6B665D">To: alex@team.example</text>
        <text x="430" y="254" font-size="12" font-family="ui-monospace, Menlo, monospace" fill="#6B665D">Subj: Updated March Budget Summary</text>
        <line x1="430" y1="266" x2="882" y2="266" stroke="#E2DDD3"/>
        <text x="430" y="288" font-size="12.5" fill="#151513">Hi Alex, attached is the updated March budget PDF</text>
        <text x="430" y="306" font-size="12.5" fill="#151513">with travel adjusted to $640 (total $3,840).</text>
        <rect x="430" y="318" width="218" height="24" rx="6" fill="#FAF8F4" stroke="#E2DDD3"/>
        <text x="442" y="334" font-size="11" font-weight="600" font-family="ui-monospace, Menlo, monospace" fill="#151513">📎 March_Budget.pdf (Attached)</text>
        <rect x="430" y="352" width="166" height="34" rx="9" fill="#141413"/>
        <text x="513" y="373" font-size="12.5" font-weight="700" fill="#FFFFFF" text-anchor="middle">Send Email</text>
        ${hitlBanner}
      `;
    }

    if (scene === "passkey_turnstile") {
      const verified = Boolean(selectedSlot);
      return `
        <text x="56" y="132" font-size="11" font-weight="700" font-family="ui-monospace, 'SF Mono', Menlo, monospace" fill="#6B665D" letter-spacing="1">LOCAL CHROME SESSION + 5S LIVE TOUCH TAKEOVER</text>
        <text x="56" y="160" font-size="21" font-weight="700" fill="#151513">Passkey, Cloudflare Turnstile &amp; App-Push Gate</text>

        <rect x="56" y="182" width="848" height="214" rx="14" fill="#FFFFFF" stroke="${verified ? "#BBF7D0" : "#F3D39C"}" stroke-width="1.5"/>
        <text x="84" y="216" font-size="14" font-weight="700" fill="#151513">Why 5s Live Takeover beats brittle bypass hacks</text>
        <text x="84" y="240" font-size="12.5" fill="#6B665D">Logged-in Chrome profile reused locally. Complete Turnstile, WebAuthn Passkey, or bank App-Push on your phone mirror.</text>

        <rect x="84" y="264" width="380" height="74" rx="12" fill="${verified ? "#ECFDF3" : "#FEF8EC"}" stroke="${verified ? "#15803D" : "#D97706"}" stroke-width="1.8"/>
        <rect x="106" y="287" width="28" height="28" rx="6" fill="${verified ? "#15803D" : "#FFFFFF"}" stroke="${verified ? "#15803D" : "#D97706"}" stroke-width="2"/>
        <text x="120" y="306" font-size="15" font-weight="800" fill="#FFFFFF" text-anchor="middle">${verified ? "✓" : ""}</text>
        <text x="150" y="298" font-size="13.5" font-weight="700" fill="#151513">${verified ? "Human Verified" : "Verify you are human"}</text>
        <text x="150" y="318" font-size="11" font-family="ui-monospace, Menlo, monospace" fill="${verified ? "#15803D" : "#B45309"}">${verified ? "Session token issued · Hand back to agent" : "Turnstile · Passkey · App-Push (Tap from phone)"}</text>

        <rect x="488" y="264" width="388" height="74" rx="12" fill="#FAF8F4" stroke="#E2DDD3"/>
        <text x="508" y="295" font-size="12.5" font-weight="700" fill="#151513">Zero-Leak Guarantee</text>
        <text x="508" y="317" font-size="11.5" fill="#6B665D">Cookies, Passkey assertions &amp; session stay inside local Chrome.</text>
        ${hitlBanner}
      `;
    }

    // Default: clinic_takeover (exact hit zones aligned with CLINIC_SLOTS)
    const slotBoxes = CLINIC_SLOTS.map((slot) => {
      const isSelected = selectedSlot === slot.label;
      const fill = isSelected ? "#141413" : status === "TAKEOVER" ? "#FEF8EC" : "#FAF8F4";
      const stroke = isSelected ? "#141413" : status === "TAKEOVER" ? "#D97706" : "#D1CBC0";
      const textFill = isSelected ? "#FFFFFF" : "#151513";
      const subFill = isSelected ? "#D6D3CD" : status === "TAKEOVER" ? "#B45309" : "#6B665D";
      return `<g>
        <rect x="${slot.xBox}" y="280" width="${slot.wBox}" height="82" rx="12" fill="${fill}" stroke="${stroke}" stroke-width="${status === "TAKEOVER" || isSelected ? 2 : 1.2}"/>
        <text x="${slot.xBox + slot.wBox / 2}" y="316" font-size="15.5" font-weight="700" fill="${textFill}" text-anchor="middle">${escapeXml(slot.label)}</text>
        <text x="${slot.xBox + slot.wBox / 2}" y="340" font-size="10.5" font-weight="600" font-family="ui-monospace, Menlo, monospace" fill="${subFill}" text-anchor="middle">${isSelected ? "✓ SELECTED BY PHONE" : status === "TAKEOVER" ? "TAP FROM PHONE" : "Available Slot"}</text>
      </g>`;
    }).join("\n");

    return `
      <text x="56" y="132" font-size="11" font-weight="700" font-family="ui-monospace, 'SF Mono', Menlo, monospace" fill="#6B665D" letter-spacing="1">CITYCARE DENTAL · LIVE TOUCH TAKEOVER</text>
      <text x="56" y="160" font-size="21" font-weight="700" fill="#151513">Select Appointment Window</text>

      <!-- Left Patient Profile -->
      <rect x="56" y="182" width="168" height="196" rx="12" fill="#FAF8F4" stroke="#E2DDD3"/>
      <text x="72" y="210" font-size="13" font-weight="700" fill="#151513">Patient Profile</text>
      <line x1="72" y1="222" x2="208" y2="222" stroke="#E2DDD3"/>
      <text x="72" y="246" font-size="12" fill="#57534E">Jin Chung</text>
      <text x="72" y="268" font-size="12" fill="#57534E">Routine Checkup</text>
      <text x="72" y="290" font-size="11.5" font-family="ui-monospace, Menlo, monospace" fill="#6B665D">Insurance #4401</text>
      <rect x="72" y="328" width="136" height="30" rx="8" fill="#ECFDF3" stroke="#BBF7D0"/>
      <text x="140" y="347" font-size="10.5" font-weight="700" font-family="ui-monospace, Menlo, monospace" fill="#15803D" text-anchor="middle">✓ Keychain Filled</text>

      <!-- Right Interactive Slot Picker -->
      <text x="244" y="212" font-size="12" font-weight="700" font-family="ui-monospace, Menlo, monospace" fill="${status === "TAKEOVER" ? "#B45309" : "#6B665D"}">${
        status === "TAKEOVER"
          ? "● LIVE MIRROR ACTIVE — TAP DIRECTLY ON A SLOT BELOW"
          : "AI FILLED 90% · HUMAN PREFERENCE REQUIRED FOR SLOT"
      }</text>
      <text x="244" y="244" font-size="14.5" font-weight="700" fill="#151513">Choose your preferred time window:</text>
      ${slotBoxes}
      ${hitlBanner}
    `;
  }
}
