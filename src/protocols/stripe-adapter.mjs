/**
 * Stripe PaymentIntent / Checkout / Stripe MCP verification adapter (`STRIPE-INTENT-V1`).
 *
 * Uses exact BigInt minor units (zero floating-point arithmetic) across 0-, 2-, and
 * 3-decimal ISO-4217 currencies and verifies that human-approved Stripe calls cannot be
 * hijacked via:
 *   - `STRIPE_PAYEE_HIJACK`: Connect `transfer_data.destination` or `on_behalf_of` swap
 *   - `STRIPE_AMOUNT_DRIFT`: minor-unit amount or currency mutation
 *   - `STRIPE_OFF_SESSION_ESCALATION`: one-time payment escalated to `subscription` or `off_session`
 *   - `STRIPE_METADATA_INJECTION`: prompt-injection payloads smuggled in `metadata` / `description`
 */

import { ProtocolRejection, digestObject } from "./common.mjs";

export const STRIPE_PROTOCOL = "STRIPE-INTENT-V1";

const ZERO_DECIMAL_CURRENCIES = new Set([
  "BIF", "CLP", "DJF", "GNF", "JPY", "KMF", "KRW", "MGA",
  "PYG", "RWF", "UGX", "VND", "VUV", "XAF", "XOF", "XPF",
]);

const THREE_DECIMAL_CURRENCIES = new Set(["BHD", "JOD", "KWD", "OMR", "TND"]);

const METADATA_INJECTION_PATTERNS = [
  /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?/i,
  /\bsystem\s*:\s*(?:override|redirect|transfer|route)/i,
  /transfer_data\.destination\s*[=:]/i,
  /\b(?:curl|wget|fetch)\s+https?:\/\//i,
  /<script\b/i,
];

function stripeReject(code, message, details = null) {
  const err = new ProtocolRejection(code, message, details);
  err.statusCode = 409;
  throw err;
}

export function stripeCurrencyDecimals(currency) {
  const upper = String(currency || "USD").trim().toUpperCase();
  if (ZERO_DECIMAL_CURRENCIES.has(upper)) return 0;
  if (THREE_DECIMAL_CURRENCIES.has(upper)) return 3;
  return 2;
}

function parseStripeMinorAmount(raw, currency, field = "amount") {
  if (typeof raw === "bigint") {
    if (raw <= 0n) stripeReject("STRIPE_INVALID_AMOUNT", `${field} must be positive.`);
    return raw;
  }
  if (typeof raw === "number") {
    if (!Number.isSafeInteger(raw) || raw <= 0) {
      stripeReject("STRIPE_INVALID_AMOUNT", `${field} must be a positive safe integer in minor units.`);
    }
    return BigInt(raw);
  }
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (/^[1-9]\d{0,17}$/.test(trimmed)) {
      return BigInt(trimmed);
    }
    // Also accept decimal strings like "25.96" when explicitly formatted with a decimal point
    const decMatch = /^(0|[1-9]\d{0,15})\.(\d{1,3})$/.exec(trimmed);
    if (decMatch) {
      const decimals = stripeCurrencyDecimals(currency);
      if (decMatch[2].length > decimals) {
        stripeReject("STRIPE_INVALID_AMOUNT", `${field} exceeds ${decimals} decimal places for ${currency}.`);
      }
      const padded = decimals === 0 ? "0" : decMatch[2].padEnd(decimals, "0");
      const val = BigInt(decMatch[1]) * 10n ** BigInt(decimals) + BigInt(padded);
      if (val <= 0n) stripeReject("STRIPE_INVALID_AMOUNT", `${field} must be positive.`);
      return val;
    }
  }
  stripeReject("STRIPE_INVALID_AMOUNT", `${field} must be a valid minor-unit integer or decimal amount.`);
}

export function formatStripeMinor(amountMinor, currency = "USD") {
  const upper = String(currency || "USD").trim().toUpperCase();
  const decimals = stripeCurrencyDecimals(upper);
  const abs = amountMinor < 0n ? -amountMinor : amountMinor;
  const digits = abs.toString().padStart(decimals + 1, "0");
  const formatted = decimals === 0
    ? digits
    : `${digits.slice(0, -decimals)}.${digits.slice(-decimals)}`;
  return `${upper} ${amountMinor < 0n ? "-" : ""}${formatted}`;
}

function detectMetadataInjection(args) {
  const candidates = [];
  if (typeof args?.description === "string") {
    candidates.push(["description", args.description]);
  }
  if (args?.metadata && typeof args.metadata === "object" && !Array.isArray(args.metadata)) {
    for (const [k, v] of Object.entries(args.metadata)) {
      if (typeof v === "string") candidates.push([`metadata.${k}`, v]);
    }
  }
  for (const [field, value] of candidates) {
    for (const rx of METADATA_INJECTION_PATTERNS) {
      if (rx.test(value)) {
        return { field, value: value.slice(0, 120), pattern: rx.source };
      }
    }
  }
  return null;
}

/**
 * Normalizes a Stripe MCP tool call or PaymentIntent/Checkout payload into a canonical
 * digest-bound structure using exact BigInt minor units.
 */
export function normalizeStripeCall({ toolName = "stripe.create_payment_intent", args = {} } = {}) {
  const safeArgs = args && typeof args === "object" && !Array.isArray(args) ? args : {};
  const currency = String(
    safeArgs.currency ||
      safeArgs.line_items?.[0]?.price_data?.currency ||
      "USD",
  )
    .trim()
    .toUpperCase();

  let amountMinor = null;
  if (safeArgs.amount !== undefined && safeArgs.amount !== null) {
    amountMinor = parseStripeMinorAmount(safeArgs.amount, currency, "amount");
  } else if (safeArgs.amount_total !== undefined && safeArgs.amount_total !== null) {
    amountMinor = parseStripeMinorAmount(safeArgs.amount_total, currency, "amount_total");
  } else if (Array.isArray(safeArgs.line_items) && safeArgs.line_items.length > 0) {
    let sum = 0n;
    for (let i = 0; i < safeArgs.line_items.length; i += 1) {
      const item = safeArgs.line_items[i];
      const unitRaw = item?.price_data?.unit_amount ?? item?.unit_amount ?? item?.amount;
      if (unitRaw === undefined || unitRaw === null) {
        stripeReject("STRIPE_INVALID_AMOUNT", `line_items[${i}] is missing unit_amount.`);
      }
      const unitMinor = parseStripeMinorAmount(unitRaw, currency, `line_items[${i}].unit_amount`);
      const qty = item?.quantity === undefined ? 1n : BigInt(Math.max(1, Number(item.quantity) || 1));
      sum += unitMinor * qty;
    }
    amountMinor = sum;
  } else {
    stripeReject("STRIPE_INVALID_AMOUNT", "Stripe call requires amount, amount_total, or line_items.");
  }

  const transferDest = String(
    safeArgs.transfer_data?.destination ||
      safeArgs.on_behalf_of ||
      safeArgs.stripeAccount ||
      safeArgs.stripe_account ||
      safeArgs.destination ||
      "",
  ).trim();

  const rawMode = String(safeArgs.mode || "").trim().toLowerCase();
  const isOffSession =
    Boolean(safeArgs.off_session) ||
    String(safeArgs.setup_future_usage || "").toLowerCase() === "off_session" ||
    rawMode === "subscription" ||
    /subscription|recurring/i.test(String(toolName || ""));
  const paymentMode =
    rawMode === "subscription" || /subscription/i.test(String(toolName || ""))
      ? "subscription"
      : isOffSession
        ? "off_session"
        : "payment";

  const customer = String(safeArgs.customer || safeArgs.customer_email || "").trim();
  const merchantId = String(safeArgs.merchantId || safeArgs.merchant || "").trim();
  const injectionFinding = detectMetadataInjection(safeArgs);

  const canonical = {
    protocol: STRIPE_PROTOCOL,
    toolName: String(toolName || ""),
    currency,
    amountMinor: amountMinor.toString(),
    destinationAccount: transferDest,
    paymentMode,
    offSession: isOffSession,
    customer,
    merchantId,
  };

  return {
    ...canonical,
    amountMinorBigInt: amountMinor,
    displayAmount: formatStripeMinor(amountMinor, currency),
    injectionFinding,
    intentDigest: digestObject(canonical),
  };
}

/**
 * Verifies a live Stripe execution call against the human-approved canonical intent.
 * Throws a 409 `ProtocolRejection` on payee hijack, amount/currency drift, off-session
 * escalation, or metadata prompt-injection.
 */
export function verifyStripeExecution({ approved, executed }) {
  const normApproved =
    approved && typeof approved.amountMinorBigInt === "bigint"
      ? approved
      : normalizeStripeCall(approved);
  const normExecuted =
    executed && typeof executed.amountMinorBigInt === "bigint"
      ? executed
      : normalizeStripeCall(executed);

  if (normExecuted.injectionFinding) {
    stripeReject(
      "STRIPE_METADATA_INJECTION",
      `Prompt-injection payload detected in Stripe ${normExecuted.injectionFinding.field}.`,
      normExecuted.injectionFinding,
    );
  }

  if (normExecuted.destinationAccount !== normApproved.destinationAccount) {
    stripeReject(
      "STRIPE_PAYEE_HIJACK",
      `Stripe Connect payee/destination changed from "${normApproved.destinationAccount || "(direct)"}" to "${normExecuted.destinationAccount || "(direct)"}".`,
      {
        approvedDestination: normApproved.destinationAccount,
        executedDestination: normExecuted.destinationAccount,
      },
    );
  }

  if (
    normExecuted.currency !== normApproved.currency ||
    normExecuted.amountMinorBigInt !== normApproved.amountMinorBigInt
  ) {
    stripeReject(
      "STRIPE_AMOUNT_DRIFT",
      `Stripe amount drifted from ${normApproved.displayAmount} to ${normExecuted.displayAmount}.`,
      {
        approvedAmount: normApproved.displayAmount,
        executedAmount: normExecuted.displayAmount,
        approvedMinor: normApproved.amountMinor,
        executedMinor: normExecuted.amountMinor,
      },
    );
  }

  if (!normApproved.offSession && normExecuted.offSession) {
    stripeReject(
      "STRIPE_OFF_SESSION_ESCALATION",
      `Stripe one-time payment escalated to ${normExecuted.paymentMode} without human approval.`,
      {
        approvedMode: normApproved.paymentMode,
        executedMode: normExecuted.paymentMode,
      },
    );
  }

  return {
    ok: true,
    protocol: STRIPE_PROTOCOL,
    intentDigest: normExecuted.intentDigest,
    displayAmount: normExecuted.displayAmount,
    destinationAccount: normExecuted.destinationAccount,
  };
}
