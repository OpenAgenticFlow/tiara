import path from "node:path";
import { DEFAULT_STATE_DIR } from "./config.mjs";
import { appendJsonl, readJsonl } from "./jsonl.mjs";
import { SecurityInvariantError } from "../guard/index.mjs";

export const DEFAULT_LEDGER_PATH = path.join(DEFAULT_STATE_DIR, "ledger.jsonl");

const DEFAULT_WINDOW_MS = 86_400_000;
const DEFAULT_PROBATION_MIN_COMMITS = 3;

function normalizeKey(value, fallback = "default") {
  const cleaned = String(value ?? "").trim().toLowerCase();
  return cleaned.length > 0 ? cleaned : fallback;
}

function roundMoney(value) {
  return Math.round(Number(value || 0) * 100) / 100;
}

function parseFinitePositive(value) {
  if (value === null || value === undefined || value === "") return null;
  const num = Number(value);
  return Number.isFinite(num) && num >= 0 ? num : null;
}

function parseCapMap(rawMap) {
  if (!rawMap || typeof rawMap !== "object" || Array.isArray(rawMap)) return {};
  const out = {};
  for (const [key, val] of Object.entries(rawMap)) {
    const k = String(key || "").trim().toLowerCase();
    const num = parseFinitePositive(val);
    if (k && num !== null) out[k] = num;
  }
  return out;
}

function matchesCapEntry(capMap, candidate) {
  if (!capMap || !candidate) return null;
  const lower = String(candidate).trim().toLowerCase();
  if (Object.hasOwn(capMap, lower)) return capMap[lower];
  return null;
}

/**
 * Persistent, zero-dependency sidecar spending cap ledger (`~/.opentiara/ledger.jsonl`, mode `0600`).
 *
 * Enforces hard per-action, rolling daily, merchant (Layer 1), and risk-group (Layer 2)
 * ceilings OUTSIDE the AI agent, counting concurrent PENDING authorizations toward the
 * rolling ceiling so parallel requests can never race past the cap.
 */
export class SpendingLedger {
  #filePath;
  #defaultProbationMinCommits;
  #reservations = new Map();
  #merchants = new Map();

  constructor({
    filePath = null,
    defaultProbationMinCommits = DEFAULT_PROBATION_MIN_COMMITS,
  } = {}) {
    this.#filePath = filePath || null;
    this.#defaultProbationMinCommits = Math.max(
      1,
      Number(defaultProbationMinCommits) || DEFAULT_PROBATION_MIN_COMMITS,
    );
    if (this.#filePath) {
      this.#loadFromDisk();
    }
  }

  #loadFromDisk() {
    if (!this.#filePath) return;
    for (const ev of readJsonl(this.#filePath)) {
      this.#applyEvent(ev);
    }
  }

  #appendEvent(ev) {
    this.#applyEvent(ev);
    this.#pruneStaleReservations(Number(ev?.tsMs) || Date.now());
    if (!this.#filePath) return;
    appendJsonl(this.#filePath, ev);
  }

  #pruneStaleReservations(nowMs = Date.now()) {
    if (this.#reservations.size <= 256) return 0;
    const staleCutoff = nowMs - 2 * DEFAULT_WINDOW_MS;
    let pruned = 0;
    for (const [ticketId, rec] of this.#reservations.entries()) {
      if (rec.status === "PENDING") continue;
      if (
        (rec.status === "RELEASED" || rec.status === "COMMITTED") &&
        (rec.updatedAtMs || rec.createdAtMs) < staleCutoff
      ) {
        this.#reservations.delete(ticketId);
        pruned += 1;
      }
    }
    return pruned;
  }

  get reservationCount() {
    return this.#reservations.size;
  }

  #ensureMerchant(merchantId) {
    const key = normalizeKey(merchantId, "unknown");
    let state = this.#merchants.get(key);
    if (!state) {
      state = {
        merchantId: key,
        fingerprint: null,
        tier: "probation",
        committedCount: 0,
        demotions: 0,
        lastVerifiedAt: null,
      };
      this.#merchants.set(key, state);
    }
    return state;
  }

  #applyEvent(ev) {
    if (!ev || typeof ev !== "object") return;
    const tsMs = Number(ev.tsMs) || Date.now();
    const tsIso = ev.ts || new Date(tsMs).toISOString();

    if (ev.type === "reserve" && ev.ticketId) {
      const merchantId = normalizeKey(ev.merchantId, "unknown");
      const merchant = this.#ensureMerchant(merchantId);
      const nextFp = ev.merchantFingerprint ? String(ev.merchantFingerprint) : "";
      if (merchant.fingerprint && (!nextFp || merchant.fingerprint !== nextFp)) {
        merchant.tier = "probation";
        merchant.committedCount = 0;
        merchant.demotions += 1;
      }
      if (nextFp) {
        merchant.fingerprint = nextFp;
        merchant.lastVerifiedAt = tsIso;
      }
      this.#reservations.set(String(ev.ticketId), {
        ticketId: String(ev.ticketId),
        merchantId,
        merchantFingerprint: nextFp || null,
        riskGroup: normalizeKey(ev.riskGroup, "default"),
        amount: roundMoney(ev.amount),
        currency: String(ev.currency || ""),
        origin: String(ev.origin || ""),
        status: "PENDING",
        humanReconciled: false,
        createdAtMs: tsMs,
        updatedAtMs: tsMs,
        createdAt: tsIso,
        updatedAt: tsIso,
        reason: null,
      });
      return;
    }

    if (ev.type === "commit" && ev.ticketId) {
      const rec = this.#reservations.get(String(ev.ticketId));
      if (!rec) return;
      if (ev.finalAmount !== null && ev.finalAmount !== undefined) {
        const parsed = parseFinitePositive(ev.finalAmount);
        if (parsed !== null) rec.amount = roundMoney(parsed);
      }
      rec.status = "COMMITTED";
      rec.updatedAtMs = tsMs;
      rec.updatedAt = tsIso;
      rec.reason = ev.reason || null;

      const allowPromotion = ev.allowProbationPromotion !== false;
      if (allowPromotion && !rec.humanReconciled) {
        rec.humanReconciled = true;
        const merchant = this.#ensureMerchant(rec.merchantId);
        merchant.committedCount += 1;
        const minCommits = Math.max(
          1,
          Number(ev.probationMinCommits) || this.#defaultProbationMinCommits,
        );
        if (merchant.tier === "probation" && merchant.committedCount >= minCommits) {
          merchant.tier = "trusted";
        }
      }
      return;
    }

    if (ev.type === "release" && ev.ticketId) {
      const rec = this.#reservations.get(String(ev.ticketId));
      if (!rec) return;
      if (rec.status === "PENDING") {
        rec.status = "RELEASED";
        rec.updatedAtMs = tsMs;
        rec.updatedAt = tsIso;
        rec.reason = String(ev.reason || "released");
      }
      return;
    }

    if (ev.type === "demote" && ev.merchantId) {
      const merchant = this.#ensureMerchant(ev.merchantId);
      merchant.tier = "probation";
      merchant.committedCount = 0;
      merchant.demotions += 1;
      if (ev.newFingerprint !== undefined) {
        merchant.fingerprint = ev.newFingerprint ? String(ev.newFingerprint) : null;
      }
      merchant.lastVerifiedAt = tsIso;
    }
  }

  getMerchantState(merchantId) {
    const key = normalizeKey(merchantId, "unknown");
    const existing = this.#merchants.get(key);
    if (!existing) {
      return {
        merchantId: key,
        fingerprint: null,
        tier: "probation",
        committedCount: 0,
        demotions: 0,
        lastVerifiedAt: null,
      };
    }
    return { ...existing };
  }

  getRollingSpend({
    windowMs = DEFAULT_WINDOW_MS,
    merchantId = null,
    riskGroup = null,
    nowMs = Date.now(),
  } = {}) {
    const cutoff = nowMs - Math.max(1000, Number(windowMs) || DEFAULT_WINDOW_MS);
    const wantedMerchant = merchantId ? normalizeKey(merchantId, "unknown") : null;
    const wantedGroup = riskGroup ? normalizeKey(riskGroup, "default") : null;

    let committed = 0;
    let pending = 0;
    for (const rec of this.#reservations.values()) {
      if (rec.status !== "PENDING" && rec.status !== "COMMITTED") continue;
      if (rec.createdAtMs < cutoff || rec.createdAtMs > nowMs + 60_000) continue;
      if (wantedMerchant && rec.merchantId !== wantedMerchant) continue;
      if (wantedGroup && rec.riskGroup !== wantedGroup) continue;
      if (rec.status === "COMMITTED") committed += rec.amount;
      else pending += rec.amount;
    }

    committed = roundMoney(committed);
    pending = roundMoney(pending);
    return {
      committed,
      pending,
      total: roundMoney(committed + pending),
    };
  }

  /**
   * Evaluates hard sidecar spending caps before issuing an approval ticket.
   * Throws SecurityInvariantError (`SPENDING_CAP_EXCEEDED`, HTTP 403) when any cap would be breached.
   */
  evaluateCaps(
    spendingCaps,
    { merchantId = "unknown", merchantFingerprint = "", riskGroup = "default", amount = 0, nowMs = Date.now() } = {},
  ) {
    const numericAmount = roundMoney(amount);
    if (!spendingCaps || !Number.isFinite(numericAmount) || numericAmount <= 0) {
      return {
        allowed: true,
        identityChanged: false,
        tier: this.getMerchantState(merchantId).tier,
        matchedRules: [],
      };
    }

    const windowHours = Number(spendingCaps.window_hours ?? spendingCaps.windowHours);
    const windowMs =
      Number.isFinite(windowHours) && windowHours > 0 ? windowHours * 3_600_000 : DEFAULT_WINDOW_MS;

    const perActionCap = parseFinitePositive(
      spendingCaps.per_action_cap ?? spendingCaps.perActionCap,
    );
    const dailyCap = parseFinitePositive(spendingCaps.daily_cap ?? spendingCaps.dailyCap);
    const probationCap = parseFinitePositive(
      spendingCaps.probation_cap ?? spendingCaps.probationCap,
    );
    const merchantCaps = parseCapMap(spendingCaps.merchant_caps ?? spendingCaps.merchantCaps);
    const riskGroupCaps = parseCapMap(spendingCaps.risk_group_caps ?? spendingCaps.riskGroupCaps);

    const normalizedMerchant = normalizeKey(merchantId, "unknown");
    const normalizedGroup = normalizeKey(riskGroup, "default");
    const fp = String(merchantFingerprint || "").trim();
    const merchantState = this.getMerchantState(normalizedMerchant);
    const identityChanged = Boolean(
      merchantState.fingerprint && (!fp || merchantState.fingerprint !== fp),
    );
    const effectiveTier = identityChanged ? "probation" : merchantState.tier;
    const matchedRules = [];

    const throwCap = (capType, limit, rolling) => {
      throw new SecurityInvariantError(
        `Spending cap exceeded (${capType}): attempted ${numericAmount} with committed=${rolling.committed} and pending=${rolling.pending} against limit=${limit}.`,
        {
          code: "SPENDING_CAP_EXCEEDED",
          statusCode: 403,
          details: {
            capType,
            limit,
            currentCommitted: rolling.committed,
            currentPending: rolling.pending,
            attempted: numericAmount,
            merchantId: normalizedMerchant,
            riskGroup: normalizedGroup,
            tier: effectiveTier,
            identityChanged,
          },
        },
      );
    };

    const rollingAll = this.getRollingSpend({ windowMs, nowMs });
    if (perActionCap !== null && numericAmount > perActionCap) {
      throwCap("per_action_cap", perActionCap, rollingAll);
    }
    if (dailyCap !== null && roundMoney(rollingAll.total + numericAmount) > dailyCap) {
      throwCap("daily_cap", dailyCap, rollingAll);
    }

    // Layer 1: Merchant cap & probation tier ceiling
    const rollingMerchant = this.getRollingSpend({
      windowMs,
      merchantId: normalizedMerchant,
      nowMs,
    });
    const explicitMerchantCap = matchesCapEntry(merchantCaps, normalizedMerchant);
    if (
      explicitMerchantCap !== null &&
      roundMoney(rollingMerchant.total + numericAmount) > explicitMerchantCap
    ) {
      throwCap(`merchant_cap:${normalizedMerchant}`, explicitMerchantCap, rollingMerchant);
    }

    if (identityChanged) {
      matchedRules.push("merchant_identity_reverify");
    }
    if (effectiveTier === "probation") {
      matchedRules.push("merchant_probation");
      if (
        probationCap !== null &&
        roundMoney(rollingMerchant.total + numericAmount) > probationCap
      ) {
        throwCap("probation_cap", probationCap, rollingMerchant);
      }
    }

    // Layer 2: Risk-group ceiling
    const groupCap = matchesCapEntry(riskGroupCaps, normalizedGroup);
    if (groupCap !== null) {
      const rollingGroup = this.getRollingSpend({
        windowMs,
        riskGroup: normalizedGroup,
        nowMs,
      });
      if (roundMoney(rollingGroup.total + numericAmount) > groupCap) {
        throwCap(`risk_group_cap:${normalizedGroup}`, groupCap, rollingGroup);
      }
    } else if (normalizedGroup !== "default") {
      const defaultGroupCap = matchesCapEntry(riskGroupCaps, "default");
      if (defaultGroupCap !== null) {
        const rollingDefault = this.getRollingSpend({
          windowMs,
          riskGroup: "default",
          nowMs,
        });
        if (roundMoney(rollingDefault.total + numericAmount) > defaultGroupCap) {
          throwCap("risk_group_cap:default", defaultGroupCap, rollingDefault);
        }
      }
    }

    return {
      allowed: true,
      identityChanged,
      tier: effectiveTier,
      matchedRules,
      rollingAll,
      rollingMerchant,
    };
  }

  reserve({
    ticketId,
    merchantId = "unknown",
    merchantFingerprint = "",
    riskGroup = "default",
    amount = 0,
    currency = "",
    origin = "",
    nowMs = Date.now(),
  } = {}) {
    if (!ticketId) return null;
    const key = String(ticketId);
    const existing = this.#reservations.get(key);
    if (existing) {
      return { ...existing };
    }
    const numericAmount = roundMoney(amount);
    if (!Number.isFinite(numericAmount) || numericAmount <= 0) {
      return null;
    }
    this.#appendEvent({
      type: "reserve",
      ticketId: key,
      merchantId: normalizeKey(merchantId, "unknown"),
      merchantFingerprint: String(merchantFingerprint || "").trim() || null,
      riskGroup: normalizeKey(riskGroup, "default"),
      amount: numericAmount,
      currency: String(currency || ""),
      origin: String(origin || ""),
      tsMs: nowMs,
      ts: new Date(nowMs).toISOString(),
    });
    return { ...this.#reservations.get(key) };
  }

  commit({
    ticketId,
    finalAmount = null,
    reason = "committed",
    probationMinCommits = null,
    allowProbationPromotion = true,
    nowMs = Date.now(),
  } = {}) {
    if (!ticketId) return null;
    const key = String(ticketId);
    if (!this.#reservations.has(key)) return null;
    this.#appendEvent({
      type: "commit",
      ticketId: key,
      finalAmount,
      reason: String(reason || "committed"),
      allowProbationPromotion: allowProbationPromotion !== false,
      probationMinCommits:
        probationMinCommits !== null ? Number(probationMinCommits) : this.#defaultProbationMinCommits,
      tsMs: nowMs,
      ts: new Date(nowMs).toISOString(),
    });
    return { ...this.#reservations.get(key) };
  }

  release({ ticketId, reason = "released", nowMs = Date.now() } = {}) {
    if (!ticketId) return null;
    const key = String(ticketId);
    const existing = this.#reservations.get(key);
    if (!existing || existing.status !== "PENDING") return null;
    this.#appendEvent({
      type: "release",
      ticketId: key,
      reason: String(reason || "released"),
      tsMs: nowMs,
      ts: new Date(nowMs).toISOString(),
    });
    return { ...this.#reservations.get(key) };
  }

  demoteMerchant(merchantId, { reason = "manual_demotion", newFingerprint = undefined, nowMs = Date.now() } = {}) {
    const key = normalizeKey(merchantId, "unknown");
    this.#appendEvent({
      type: "demote",
      merchantId: key,
      reason: String(reason || "manual_demotion"),
      ...(newFingerprint !== undefined ? { newFingerprint } : {}),
      tsMs: nowMs,
      ts: new Date(nowMs).toISOString(),
    });
    return this.getMerchantState(key);
  }

  getReservation(ticketId) {
    const rec = this.#reservations.get(String(ticketId || ""));
    return rec ? { ...rec } : null;
  }

  summary({ windowMs = DEFAULT_WINDOW_MS, nowMs = Date.now() } = {}) {
    let activePendingCount = 0;
    for (const rec of this.#reservations.values()) {
      if (rec.status === "PENDING") activePendingCount += 1;
    }
    return {
      rolling24h: this.getRollingSpend({ windowMs, nowMs }),
      activePendingCount,
      merchants: Array.from(this.#merchants.values()).map((m) => ({ ...m })),
    };
  }
}
