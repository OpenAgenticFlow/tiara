/**
 * Google Pay `PaymentDataRequest` v2 & AP2 Cross-Protocol Verification Adapter (`GOOGLE-PAY-V2`).
 *
 * Validates Google Pay v2 payloads with exact BigInt minor units and prevents:
 *   - `GOOGLE_PAY_TOKENIZATION_HIJACK`: swapping `gatewayMerchantId`, `gateway`, `type`, or `DIRECT` `publicKey`
 *   - `GOOGLE_PAY_AMOUNT_DRIFT`: mutating `transactionInfo.totalPrice` or `currencyCode`
 *   - `GOOGLE_PAY_MERCHANT_DRIFT`: mutating `merchantInfo.merchantId` or `merchantName`
 *   - `GOOGLE_PAY_DISPLAY_ITEMS_MISMATCH`: `displayItems` sum diverging from `totalPrice`
 *   - `GOOGLE_PAY_AP2_CART_MISMATCH`: cross-protocol escalation between a signed Google AP2
 *     `CartMandate` and the downstream Google Pay `PaymentDataRequest`
 */

import { ProtocolRejection, digestObject, parseDecimalMinor, formatMinor } from "./common.mjs";

export const GOOGLE_PAY_PROTOCOL = "GOOGLE-PAY-V2";

function gpayReject(code, message, details = null) {
  const err = new ProtocolRejection(code, message, details);
  err.statusCode = 409;
  throw err;
}

function normalizeTokenizationSpec(method, index) {
  const spec = method?.tokenizationSpecification;
  if (!spec || typeof spec !== "object") {
    gpayReject(
      "GOOGLE_PAY_INVALID_REQUEST",
      `allowedPaymentMethods[${index}].tokenizationSpecification is required.`,
    );
  }
  const type = String(spec.type || "").trim().toUpperCase();
  const params = spec.parameters && typeof spec.parameters === "object" ? spec.parameters : {};
  if (type === "PAYMENT_GATEWAY") {
    const gateway = String(params.gateway || "").trim().toLowerCase();
    const gatewayMerchantId = String(params.gatewayMerchantId || "").trim();
    if (!gateway || !gatewayMerchantId) {
      gpayReject(
        "GOOGLE_PAY_INVALID_REQUEST",
        `allowedPaymentMethods[${index}] PAYMENT_GATEWAY requires gateway and gatewayMerchantId.`,
      );
    }
    return {
      methodType: String(method?.type || "CARD").trim().toUpperCase(),
      type,
      gateway,
      gatewayMerchantId,
      publicKey: "",
    };
  }
  if (type === "DIRECT") {
    const publicKey = String(params.publicKey || "").trim();
    const protocolVersion = String(params.protocolVersion || "ECv2").trim();
    if (!publicKey) {
      gpayReject(
        "GOOGLE_PAY_INVALID_REQUEST",
        `allowedPaymentMethods[${index}] DIRECT tokenization requires publicKey.`,
      );
    }
    return {
      methodType: String(method?.type || "CARD").trim().toUpperCase(),
      type,
      gateway: "",
      gatewayMerchantId: "",
      protocolVersion,
      publicKey,
    };
  }
  gpayReject("GOOGLE_PAY_INVALID_REQUEST", `Unsupported Google Pay tokenization type: ${type || "(empty)"}`);
}

/**
 * Normalizes a Google Pay `PaymentDataRequest` v2 into a deterministic digest-bound record.
 */
export function normalizeGooglePayRequest(paymentDataRequest) {
  const req =
    paymentDataRequest && typeof paymentDataRequest === "object" && !Array.isArray(paymentDataRequest)
      ? paymentDataRequest
      : null;
  if (!req) {
    gpayReject("GOOGLE_PAY_INVALID_REQUEST", "Google Pay PaymentDataRequest object is required.");
  }

  const apiVersion = Number(req.apiVersion ?? 2);
  if (apiVersion !== 2) {
    gpayReject("GOOGLE_PAY_UNSUPPORTED_VERSION", `Expected Google Pay apiVersion 2, got ${apiVersion}.`);
  }

  const merchantInfo = req.merchantInfo && typeof req.merchantInfo === "object" ? req.merchantInfo : {};
  const merchantId = String(merchantInfo.merchantId || "").trim();
  const merchantName = String(merchantInfo.merchantName || "").trim();
  if (!merchantId && !merchantName) {
    gpayReject("GOOGLE_PAY_INVALID_REQUEST", "merchantInfo.merchantId or merchantName is required.");
  }

  const tx = req.transactionInfo && typeof req.transactionInfo === "object" ? req.transactionInfo : null;
  if (!tx) {
    gpayReject("GOOGLE_PAY_INVALID_REQUEST", "transactionInfo is required.");
  }
  const currencyCode = String(tx.currencyCode || "USD").trim().toUpperCase();
  const totalPriceStatus = String(tx.totalPriceStatus || "FINAL").trim().toUpperCase();
  const totalPriceMinor = parseDecimalMinor(String(tx.totalPrice ?? ""), currencyCode, {
    field: "transactionInfo.totalPrice",
  });

  if (Array.isArray(tx.displayItems) && tx.displayItems.length > 0 && totalPriceStatus === "FINAL") {
    let sumMinor = 0n;
    let allFinal = true;
    for (let i = 0; i < tx.displayItems.length; i += 1) {
      const item = tx.displayItems[i];
      if (String(item?.status || "FINAL").toUpperCase() !== "FINAL") {
        allFinal = false;
        break;
      }
      if (typeof item?.price === "string" && item.price.trim().startsWith("-")) {
        const discount = parseDecimalMinor(item.price.trim().slice(1), currencyCode, {
          field: `displayItems[${i}].price`,
          allowZero: true,
        });
        sumMinor -= discount;
      } else {
        sumMinor += parseDecimalMinor(String(item?.price ?? "0"), currencyCode, {
          field: `displayItems[${i}].price`,
          allowZero: true,
        });
      }
    }
    if (allFinal && sumMinor !== totalPriceMinor) {
      gpayReject(
        "GOOGLE_PAY_DISPLAY_ITEMS_MISMATCH",
        `Google Pay displayItems sum (${formatMinor(sumMinor, currencyCode)}) does not match totalPrice (${formatMinor(totalPriceMinor, currencyCode)}).`,
        {
          displayItemsSum: formatMinor(sumMinor, currencyCode),
          totalPrice: formatMinor(totalPriceMinor, currencyCode),
        },
      );
    }
  }

  const methods = Array.isArray(req.allowedPaymentMethods) ? req.allowedPaymentMethods : [];
  if (methods.length === 0) {
    gpayReject("GOOGLE_PAY_INVALID_REQUEST", "allowedPaymentMethods must contain at least one payment method.");
  }
  const tokenizationSpecs = methods.map((m, i) => normalizeTokenizationSpec(m, i));

  const canonical = {
    protocol: GOOGLE_PAY_PROTOCOL,
    apiVersion: 2,
    merchantId,
    merchantName,
    currencyCode,
    totalPriceMinor: totalPriceMinor.toString(),
    totalPriceStatus,
    tokenizationSpecs,
  };

  return {
    ...canonical,
    totalPriceMinorBigInt: totalPriceMinor,
    displayAmount: `${currencyCode} ${formatMinor(totalPriceMinor, currencyCode)}`,
    requestDigest: digestObject(canonical),
  };
}

/**
 * Verifies a live Google Pay `PaymentDataRequest` execution against the human-approved request.
 */
export function verifyGooglePayExecution({ approved, executed }) {
  const normApproved =
    approved && typeof approved.totalPriceMinorBigInt === "bigint"
      ? approved
      : normalizeGooglePayRequest(approved);
  const normExecuted =
    executed && typeof executed.totalPriceMinorBigInt === "bigint"
      ? executed
      : normalizeGooglePayRequest(executed);

  const approvedTokenDigest = digestObject(normApproved.tokenizationSpecs);
  const executedTokenDigest = digestObject(normExecuted.tokenizationSpecs);
  if (executedTokenDigest !== approvedTokenDigest) {
    gpayReject(
      "GOOGLE_PAY_TOKENIZATION_HIJACK",
      "Google Pay tokenizationSpecification (gatewayMerchantId or DIRECT publicKey) was altered after approval.",
      {
        approvedTokenization: normApproved.tokenizationSpecs,
        executedTokenization: normExecuted.tokenizationSpecs,
      },
    );
  }

  if (
    normExecuted.merchantId !== normApproved.merchantId ||
    normExecuted.merchantName !== normApproved.merchantName
  ) {
    gpayReject(
      "GOOGLE_PAY_MERCHANT_DRIFT",
      `Google Pay merchant drifted from "${normApproved.merchantId || normApproved.merchantName}" to "${normExecuted.merchantId || normExecuted.merchantName}".`,
      {
        approvedMerchant: { merchantId: normApproved.merchantId, merchantName: normApproved.merchantName },
        executedMerchant: { merchantId: normExecuted.merchantId, merchantName: normExecuted.merchantName },
      },
    );
  }

  if (
    normExecuted.currencyCode !== normApproved.currencyCode ||
    normExecuted.totalPriceMinorBigInt !== normApproved.totalPriceMinorBigInt
  ) {
    gpayReject(
      "GOOGLE_PAY_AMOUNT_DRIFT",
      `Google Pay amount drifted from ${normApproved.displayAmount} to ${normExecuted.displayAmount}.`,
      {
        approvedAmount: normApproved.displayAmount,
        executedAmount: normExecuted.displayAmount,
      },
    );
  }

  return {
    ok: true,
    protocol: GOOGLE_PAY_PROTOCOL,
    requestDigest: normExecuted.requestDigest,
    displayAmount: normExecuted.displayAmount,
    merchantId: normExecuted.merchantId,
  };
}

/**
 * Cross-protocol verifier: ensures a downstream Google Pay `PaymentDataRequest` strictly
 * matches an upstream Google AP2 `CartMandate` (merchantId, currency, exact BigInt total,
 * and optional pinned gatewayMerchantId).
 */
export function verifyGooglePayAgainstAp2Cart({ googlePayRequest, ap2Cart, pinnedGatewayMerchantId = null }) {
  const normGpay =
    googlePayRequest && typeof googlePayRequest.totalPriceMinorBigInt === "bigint"
      ? googlePayRequest
      : normalizeGooglePayRequest(googlePayRequest);

  if (!ap2Cart || typeof ap2Cart !== "object") {
    gpayReject("GOOGLE_PAY_AP2_CART_MISMATCH", "AP2 CartMandate is required for cross-protocol verification.");
  }

  const cartCurrency = String(ap2Cart.currency || "USD").trim().toUpperCase();
  const cartTotalRaw = ap2Cart.total ?? ap2Cart.amount;
  const cartTotalMinor = parseDecimalMinor(String(cartTotalRaw ?? ""), cartCurrency, {
    field: "ap2Cart.total",
  });
  const cartMerchantId = String(ap2Cart.merchantId || "").trim();

  if (cartMerchantId && normGpay.merchantId && normGpay.merchantId !== cartMerchantId) {
    gpayReject(
      "GOOGLE_PAY_AP2_CART_MISMATCH",
      `Google Pay merchantId "${normGpay.merchantId}" does not match AP2 CartMandate merchantId "${cartMerchantId}".`,
      { ap2MerchantId: cartMerchantId, googlePayMerchantId: normGpay.merchantId },
    );
  }

  if (normGpay.currencyCode !== cartCurrency || normGpay.totalPriceMinorBigInt !== cartTotalMinor) {
    gpayReject(
      "GOOGLE_PAY_AP2_CART_MISMATCH",
      `Google Pay total (${normGpay.displayAmount}) diverges from signed AP2 CartMandate (${cartCurrency} ${formatMinor(cartTotalMinor, cartCurrency)}).`,
      {
        ap2Total: `${cartCurrency} ${formatMinor(cartTotalMinor, cartCurrency)}`,
        googlePayTotal: normGpay.displayAmount,
      },
    );
  }

  if (pinnedGatewayMerchantId) {
    const mismatched = normGpay.tokenizationSpecs.find(
      (s) => s.type === "PAYMENT_GATEWAY" && s.gatewayMerchantId !== pinnedGatewayMerchantId,
    );
    if (mismatched) {
      gpayReject(
        "GOOGLE_PAY_TOKENIZATION_HIJACK",
        `Google Pay gatewayMerchantId "${mismatched.gatewayMerchantId}" does not match AP2-pinned "${pinnedGatewayMerchantId}".`,
        { expectedGatewayMerchantId: pinnedGatewayMerchantId, actualGatewayMerchantId: mismatched.gatewayMerchantId },
      );
    }
  }

  return {
    ok: true,
    protocol: `${GOOGLE_PAY_PROTOCOL}+AP2`,
    requestDigest: normGpay.requestDigest,
    cartMerchantId,
    displayAmount: normGpay.displayAmount,
  };
}
