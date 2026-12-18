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
};

const CLINIC_SLOTS = [
  { label: "Thu 10:30 AM", xMin: 0.22, xMax: 0.45, yMin: 0.5, yMax: 0.68, xBox: 244, wBox: 200 },
  { label: "Thu 2:00 PM", xMin: 0.46, xMax: 0.69, yMin: 0.5, yMax: 0.68, xBox: 464, wBox: 200 },
  { label: "Fri 9:15 AM", xMin: 0.7, xMax: 0.94, yMin: 0.5, yMax: 0.68, xBox: 684, wBox: 200 },
];

/**
 * Layer 4 Built-in Local Simulator Node.
 * Generates live light-mode MacBook Chrome/Finder viewport SVGs and provides
 * deterministic hooks for blind OTP injection and phone Touch Takeover clicks.
 */
export class SimulatorNode {
  #onBlindSecretForTest = null;

  constructor({ onBlindSecretForTest = null } = {}) {
    this.#onBlindSecretForTest = onBlindSecretForTest;
  }

  setBlindSecretHookForTest(fn) {
    this.#onBlindSecretForTest = fn;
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
    }

    return {
      clicked: true,
      x: nx,
      y: ny,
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
    const url = SCENE_URLS[scene] || "https://localhost:7742";
    const statusColors = {
      RUNNING: { bg: "#EEF2FF", fg: "#4338CA", dot: "#4F46E5", label: "RUNNING ON MACBOOK" },
      AWAITING_OTP: { bg: "#ECFEFF", fg: "#0E7490", dot: "#06B6D4", label: "AWAITING BLIND OTP" },
      TAKEOVER: { bg: "#F5F3FF", fg: "#6D28D9", dot: "#7C3AED", label: "LIVE TOUCH TAKEOVER" },
      PAUSED_FOR_HUMAN: { bg: "#FEF3C7", fg: "#B45309", dot: "#D97706", label: "PAUSED_FOR_HUMAN" },
      COMPLETED: { bg: "#ECFDF5", fg: "#047857", dot: "#059669", label: "COMPLETED" },
      REJECTED: { bg: "#FEF2F2", fg: "#B91C1C", dot: "#DC2626", label: "REJECTED BY HUMAN" },
      KILLED: { bg: "#FEF2F2", fg: "#B91C1C", dot: "#DC2626", label: "STOPPED BY KILL SWITCH" },
    };
    const badge = statusColors[status] || statusColors.RUNNING;

    const sceneBody = this.#renderSceneBody({ scene, status, otpMasked, selectedSlot, hitlTitle });
    const cursorSvg = cursor
      ? `<g>
          <circle cx="${Math.round(cursor.x * 960)}" cy="${Math.round(cursor.y * 560)}" r="22" fill="#4F46E5" fill-opacity="0.18" stroke="#4F46E5" stroke-width="2.5"/>
          <circle cx="${Math.round(cursor.x * 960)}" cy="${Math.round(cursor.y * 560)}" r="6" fill="#4F46E5"/>
        </g>`
      : "";

    const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 560" width="960" height="560" font-family="-apple-system, BlinkMacSystemFont, 'SF Pro Text', Inter, sans-serif">
  <defs>
    <linearGradient id="bgWall" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#E2E8F0"/>
      <stop offset="100%" stop-color="#CBD5E1"/>
    </linearGradient>
    <filter id="winShadow" x="-10%" y="-10%" width="120%" height="125%">
      <feDropShadow dx="0" dy="14" stdDeviation="16" flood-color="#0F172A" flood-opacity="0.14"/>
    </filter>
  </defs>

  <!-- Bright macOS Desktop Wallpaper -->
  <rect width="960" height="560" fill="url(#bgWall)"/>

  <!-- macOS Menu Bar -->
  <rect width="960" height="30" fill="#FFFFFF" fill-opacity="0.88"/>
  <text x="18" y="20" font-size="13" font-weight="700" fill="#0F172A">MacBook Pro</text>
  <text x="115" y="20" font-size="12" fill="#475569">Chrome · Live Agent Session</text>
  <rect x="690" y="5" width="254" height="20" rx="10" fill="${badge.bg}"/>
  <circle cx="705" cy="15" r="4" fill="${badge.dot}"/>
  <text x="716" y="19" font-size="10.5" font-weight="700" fill="${badge.fg}">${escapeXml(badge.label)}</text>

  <!-- Chrome Browser Window -->
  <g filter="url(#winShadow)">
    <rect x="34" y="46" width="892" height="476" rx="14" fill="#FFFFFF" stroke="#E2E8F0" stroke-width="1.5"/>
    <!-- Chrome Toolbar -->
    <path d="M34 60 a14 14 0 0 1 14 -14 h864 a14 14 0 0 1 14 14 v34 h-892 z" fill="#F8FAFC"/>
    <circle cx="58" cy="70" r="5.5" fill="#EF4444"/>
    <circle cx="76" cy="70" r="5.5" fill="#F59E0B"/>
    <circle cx="94" cy="70" r="5.5" fill="#10B981"/>
    <rect x="128" y="57" width="585" height="26" rx="13" fill="#FFFFFF" stroke="#CBD5E1"/>
    <text x="146" y="74" font-size="12" fill="#334155">${escapeXml(url)}</text>
    <rect x="726" y="57" width="184" height="26" rx="13" fill="#EEF2FF"/>
    <text x="740" y="74" font-size="11" font-weight="600" fill="#4338CA">OpenTiara Tunnel Active</text>
    <line x1="34" y1="94" x2="926" y2="94" stroke="#E2E8F0"/>
  </g>

  ${sceneBody}

  <!-- Bottom Step Pill -->
  <rect x="54" y="482" width="852" height="28" rx="8" fill="#F8FAFC" stroke="#E2E8F0"/>
  <text x="70" y="500" font-size="12" font-weight="600" fill="#0F172A">Step: ${escapeXml(stepTitle || "Ready")}</text>
  <text x="890" y="500" font-size="11" fill="#64748B" text-anchor="end">Zero Cloud Vault · Local-First</text>

  ${cursorSvg}
</svg>`;

    return `data:image/svg+xml;base64,${Buffer.from(svg, "utf8").toString("base64")}`;
  }

  #renderSceneBody({ scene, status, otpMasked, selectedSlot, hitlTitle }) {
    const hitlBanner =
      status === "PAUSED_FOR_HUMAN"
        ? `<g>
            <rect x="58" y="408" width="844" height="62" rx="10" fill="#FFFBEB" stroke="#F59E0B" stroke-width="2"/>
            <text x="78" y="434" font-size="13" font-weight="700" fill="#92400E">PAUSED_FOR_HUMAN — Approval Required on Pocket Command Deck</text>
            <text x="78" y="454" font-size="12" fill="#B45309">Blocked Action: ${escapeXml(hitlTitle || "Irreversible confirmation")}</text>
          </g>`
        : "";

    if (scene === "hotel") {
      const otpDisplay = otpMasked || "Waiting for SMS code...";
      const otpColor = otpMasked ? "#059669" : "#0E7490";
      return `
        <text x="64" y="138" font-size="22" font-weight="700" fill="#0F172A">Kyoto Grand Hotel — Modify Reservation</text>
        <text x="64" y="162" font-size="13" fill="#475569">Logged-in Chrome Profile · work-automation-isolated</text>
        <rect x="64" y="184" width="400" height="198" rx="12" fill="#F8FAFC" stroke="#E2E8F0"/>
        <text x="84" y="214" font-size="14" font-weight="700" fill="#0F172A">Booking #KG-88412</text>
        <text x="84" y="242" font-size="13" fill="#475569">Original Dates: Oct 18 – Oct 21</text>
        <text x="84" y="268" font-size="13" font-weight="700" fill="#4F46E5">New Dates: Oct 20 – Oct 23 (Flexible)</text>
        <text x="84" y="298" font-size="12" fill="#64748B">Fare Difference: $0 (Free Rebooking Eligible)</text>
        <rect x="84" y="324" width="210" height="36" rx="8" fill="#4F46E5"/>
        <text x="189" y="347" font-size="13" font-weight="700" fill="#FFFFFF" text-anchor="middle">Confirm New Dates</text>

        <rect x="488" y="184" width="408" height="198" rx="12" fill="#ECFEFF" stroke="#06B6D4" stroke-width="1.5"/>
        <text x="510" y="214" font-size="14" font-weight="700" fill="#0E7490">tiara-vault · Scoped Blind SMS OTP</text>
        <text x="510" y="240" font-size="12" fill="#155E75">Allowed Origin: https://booking.example.com</text>
        <text x="510" y="262" font-size="12" fill="#155E75">Target DOM: input[name="otp"]</text>
        <rect x="510" y="282" width="364" height="44" rx="8" fill="#FFFFFF" stroke="#67E8F9"/>
        <text x="692" y="310" font-size="18" font-weight="700" fill="${otpColor}" text-anchor="middle" letter-spacing="4">${escapeXml(otpDisplay)}</text>
        <text x="510" y="352" font-size="11.5" fill="#0E7490">LLM Prompt Exposure: NONE (Strict Zero-Knowledge)</text>
        ${hitlBanner}
      `;
    }

    if (scene === "pdf_upload") {
      return `
        <rect x="64" y="118" width="270" height="270" rx="12" fill="#F8FAFC" stroke="#CBD5E1"/>
        <text x="84" y="148" font-size="14" font-weight="700" fill="#0F172A">MacBook Finder · Desktop</text>
        <rect x="84" y="168" width="230" height="46" rx="8" fill="#FFFFFF" stroke="#E2E8F0"/>
        <text x="98" y="196" font-size="12.5" font-weight="600" fill="#0F172A">Signed_Lease_2026.pdf (1.4 MB)</text>
        <rect x="84" y="226" width="230" height="46" rx="8" fill="#FFFFFF" stroke="#E2E8F0"/>
        <text x="98" y="254" font-size="12.5" font-weight="600" fill="#0F172A">Paystub_March.pdf (420 KB)</text>
        <text x="84" y="306" font-size="11.5" fill="#059669" font-weight="600">Scoped Desktop Read Verified</text>

        <rect x="356" y="118" width="540" height="270" rx="12" fill="#FFFFFF" stroke="#CBD5E1"/>
        <text x="380" y="152" font-size="18" font-weight="700" fill="#0F172A">Resident Portal — Annual Renewal Upload</text>
        <rect x="380" y="176" width="492" height="120" rx="10" fill="#EEF2FF" stroke="#818CF8" stroke-dasharray="6 4"/>
        <text x="404" y="212" font-size="13" font-weight="700" fill="#3730A3">Attached from Home MacBook:</text>
        <text x="404" y="238" font-size="12.5" fill="#4338CA">1. Signed_Lease_2026.pdf — Uploaded 100%</text>
        <text x="404" y="262" font-size="12.5" fill="#4338CA">2. Paystub_March.pdf — Uploaded 100%</text>
        <rect x="380" y="318" width="220" height="38" rx="8" fill="#4F46E5"/>
        <text x="490" y="342" font-size="13" font-weight="700" fill="#FFFFFF" text-anchor="middle">Submit Final Documents</text>
        ${hitlBanner}
      `;
    }

    if (scene === "budget_gmail") {
      return `
        <rect x="64" y="118" width="320" height="270" rx="12" fill="#F8FAFC" stroke="#CBD5E1"/>
        <text x="84" y="148" font-size="14" font-weight="700" fill="#0F172A">March_Budget.xlsx (Local MacBook)</text>
        <text x="84" y="182" font-size="12.5" fill="#334155">Rent &amp; Utilities ...... $2,100</text>
        <text x="84" y="210" font-size="12.5" fill="#334155">Groceries &amp; Dining .... $1,100</text>
        <rect x="78" y="224" width="290" height="30" rx="6" fill="#EEF2FF"/>
        <text x="84" y="244" font-size="12.5" font-weight="700" fill="#4338CA">Travel: $520 → $640 (Updated)</text>
        <line x1="84" y1="274" x2="360" y2="274" stroke="#CBD5E1"/>
        <text x="84" y="302" font-size="14" font-weight="700" fill="#0F172A">Monthly Total: $3,840</text>
        <text x="84" y="336" font-size="12" fill="#059669" font-weight="600">Exported March_Budget.pdf</text>

        <rect x="404" y="118" width="492" height="270" rx="12" fill="#FFFFFF" stroke="#CBD5E1"/>
        <text x="426" y="148" font-size="16" font-weight="700" fill="#0F172A">Gmail — Draft Message</text>
        <text x="426" y="180" font-size="12.5" fill="#475569">To: alex@team.example</text>
        <text x="426" y="204" font-size="12.5" fill="#475569">Subject: Updated March Budget Summary</text>
        <text x="426" y="242" font-size="12.5" fill="#334155">Hi Alex, attached is the updated March</text>
        <text x="426" y="262" font-size="12.5" fill="#334155">budget PDF with travel adjusted to $640.</text>
        <rect x="426" y="282" width="210" height="26" rx="6" fill="#F1F5F9" stroke="#CBD5E1"/>
        <text x="440" y="299" font-size="11.5" font-weight="600" fill="#0F172A">March_Budget.pdf (Attached)</text>
        <rect x="426" y="324" width="160" height="36" rx="8" fill="#2563EB"/>
        <text x="506" y="347" font-size="13" font-weight="700" fill="#FFFFFF" text-anchor="middle">Send Email</text>
        ${hitlBanner}
      `;
    }

    // Default: clinic_takeover
    const slotBoxes = CLINIC_SLOTS.map((slot) => {
      const isSelected = selectedSlot === slot.label;
      const fill = isSelected ? "#4F46E5" : "#F8FAFC";
      const stroke = isSelected ? "#3730A3" : status === "TAKEOVER" ? "#7C3AED" : "#CBD5E1";
      const textFill = isSelected ? "#FFFFFF" : "#0F172A";
      return `<g>
        <rect x="${slot.xBox}" y="280" width="${slot.wBox}" height="82" rx="12" fill="${fill}" stroke="${stroke}" stroke-width="${status === "TAKEOVER" || isSelected ? 2.5 : 1.5}"/>
        <text x="${slot.xBox + slot.wBox / 2}" y="318" font-size="15" font-weight="700" fill="${textFill}" text-anchor="middle">${escapeXml(slot.label)}</text>
        <text x="${slot.xBox + slot.wBox / 2}" y="342" font-size="11.5" fill="${isSelected ? "#E0E7FF" : "#64748B"}" text-anchor="middle">${isSelected ? "SELECTED BY PHONE TAP" : "Available Slot"}</text>
      </g>`;
    }).join("\n");

    return `
      <text x="64" y="138" font-size="21" font-weight="700" fill="#0F172A">CityCare Dental — Appointment Time Selection</text>
      <text x="64" y="162" font-size="13" fill="#475569">Patient details auto-filled from OS Keychain · Phone Takeover ready</text>
      <rect x="64" y="182" width="160" height="190" rx="12" fill="#F8FAFC" stroke="#E2E8F0"/>
      <text x="80" y="212" font-size="13" font-weight="700" fill="#0F172A">Patient Profile</text>
      <text x="80" y="240" font-size="12" fill="#334155">Name: Jin Chung</text>
      <text x="80" y="264" font-size="12" fill="#334155">Visit: Checkup</text>
      <text x="80" y="288" font-size="12" fill="#059669" font-weight="600">Form Filled OK</text>

      <text x="244" y="256" font-size="14" font-weight="700" fill="${status === "TAKEOVER" ? "#6D28D9" : "#0F172A"}">${
        status === "TAKEOVER"
          ? "Tap a time slot directly on this mirrored MacBook screen:"
          : "Preferred Appointment Window:"
      }</text>
      ${slotBoxes}
      ${hitlBanner}
    `;
  }
}
