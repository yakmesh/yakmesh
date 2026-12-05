/*
 * YAKMESH™: Yielding Atomic Kernel Modular Encryption Secured Hub
 * Copyright (C) 2026 YAKMESH™ / [JGP]
 *
 * TRADEMARK NOTICE:
 * YAKMESH™ is a trademark of PeerQuanta, application pending (Serial No. 99594620).
 * Unauthorized use of the YAKMESH™ name, logo, or branding is strictly prohibited.
 *
 * LICENSE:
 * This Source Code Form is subject to the terms of the YAKMESH
 * NETWORK ENGINE LICENSE AGREEMENT, v. 1.0. If a copy of that
 * license agreement was not distributed with this file, You can
 * find a link to the license at https://yakmesh.dev/license
 *
 * This Source Code Form is "Incompatible With Secondary Licenses",
 * as defined in the YAKMESH NETWORK ENGINE LICENSE AGREEMENT, v. 1.0.
 *
 * "The standard is binary. The reality is ternary. The resonance is 432."
 */
/**
 * Yakmesh DHARMA→STRIKE Bridge — content harm becomes reputational consequence
 *
 * ═══════════════════════════════════════════════════════════════════════════════
 * ONE-DIRECTIONAL BY DESIGN
 * ═══════════════════════════════════════════════════════════════════════════════
 *
 * DHARMA judges what is said, never who says it — so KARMA must never flow
 * back into content judgment (that would be identity-based filtering, the
 * exact thing DHARMA exists to refuse). The coupling runs one way only:
 * actions have consequences on standing. The wheel of cause and effect.
 *
 * SEVERITY SCALING (ratified 2026-12-04, designer's doctrine):
 *   CRITICAL / HIGH  — actionable harm: exploitation, trafficking, incitement.
 *                      Immediate strike. This software does not facilitate
 *                      illegal activity; it punishes it severely, and the
 *                      severity is deliberate legal defense for the network.
 *   MEDIUM           — escalates on repetition: N violations within the
 *                      window issue one strike. A single lapse is human;
 *                      a pattern is intent.
 *   LOW              — never reputational. Operational noise stays operational.
 *
 * DOMAIN BOUNDARY — this bridge is for CONTENT MODERATION ONLY. SAKSHI's
 * remediation-not-exile philosophy governs computational disagreement
 * (attack surface, false-flag survivability) — a deliberately different
 * domain. Three severe content strikes IS a hardware ban; that is intended,
 * not in tension.
 *
 * IDENTITY: every yakapp chatter carries a mesh identity — there is no chat
 * outside a yakmesh node. The resolver maps violation context → mesh
 * identity; where identity cannot be resolved the violation is surfaced
 * (never silently dropped) but no strike issues — punishment misattributed
 * is worse than punishment deferred.
 *
 * Follows the StrikeRevocationBridge idiom: small, injectable, no I/O,
 * no network, no filesystem — composition belongs to the integrator.
 *
 * @module security/dharma-strike-bridge
 */

/** Severity tiers as declared by DHARMA's category table. */
const SEVERITY = Object.freeze({
  CRITICAL: 'critical',
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low',
});

export const DHARMA_STRIKE_DEFAULTS = Object.freeze({
  // MEDIUM violations within this window escalate into one strike.
  mediumEscalationCount: 3,
  mediumEscalationWindowMs: 7 * 24 * 60 * 60 * 1000, // 7 days — mirrors PROBATION duration
});

export class DharmaStrikeBridge {
  /**
   * @param {Object} deps
   * @param {Object} deps.strikeRegistry - StrikeRegistry instance
   * @param {(context: Object) => {hardwareFingerprint: string|null, nodeId: string|null}} [deps.resolveIdentity]
   *   maps a violation's context to the offender's mesh identity.
   *   Default: pass-through of context.hardwareFingerprint / context.nodeId
   *   (userId is accepted as nodeId — chatters are mesh identities).
   * @param {Object} [deps.scaling] - override DHARMA_STRIKE_DEFAULTS
   * @param {(event: Object) => void} [deps.onUnresolvable] - surfacing hook
   *   for violations whose offender cannot be mesh-identified
   */
  constructor({ strikeRegistry, resolveIdentity, scaling, onUnresolvable } = {}) {
    if (!strikeRegistry) throw new Error('DharmaStrikeBridge: strikeRegistry required');
    this.strikeRegistry = strikeRegistry;
    this.resolveIdentity = resolveIdentity || ((ctx = {}) => ({
      hardwareFingerprint: ctx.hardwareFingerprint || null,
      nodeId: ctx.nodeId || ctx.userId || null,
    }));
    this.scaling = { ...DHARMA_STRIKE_DEFAULTS, ...(scaling || {}) };
    this.onUnresolvable = onUnresolvable || (() => {});
    // MEDIUM repetition ledger: fingerprint|nodeId → timestamps[]
    this._mediumLedger = new Map();
  }

  /**
   * Handle one DHARMA moderation result. Wire to the moderator's
   * 'violation' event or call inline after checkContent.
   * @param {Object} result - checkContent result ({action, violations, ...})
   * @param {Object} context - the same context passed to checkContent
   * @returns {Object} disposition — what the bridge did and why
   */
  handleViolation(result, context = {}) {
    if (!result || !Array.isArray(result.violations) || result.violations.length === 0) {
      return { strikeIssued: false, reason: 'NO_VIOLATIONS' };
    }

    const topSeverity = this._topSeverity(result.violations);
    const categories = result.violations.map(v => v.categoryId);

    if (topSeverity === SEVERITY.LOW || !topSeverity) {
      return { strikeIssued: false, reason: 'BELOW_REPUTATIONAL_THRESHOLD', severity: topSeverity ?? null };
    }

    const identity = this.resolveIdentity(context) || {};
    const fingerprint = identity.hardwareFingerprint || identity.nodeId;
    if (!fingerprint) {
      // Surface loudly — an unattributable severe violation is operationally
      // important — but issue nothing. Misattributed punishment is worse.
      this.onUnresolvable({ result, context, categories });
      return { strikeIssued: false, reason: 'IDENTITY_UNRESOLVABLE', severity: topSeverity };
    }

    if (topSeverity === SEVERITY.MEDIUM) {
      return this._handleMedium(fingerprint, identity.nodeId, categories, result);
    }

    // CRITICAL / HIGH — immediate strike.
    return this._issueStrike(fingerprint, identity.nodeId, categories, result, topSeverity);
  }

  _handleMedium(fingerprint, nodeId, categories, result) {
    const now = Date.now();
    const key = fingerprint;
    const windowMs = this.scaling.mediumEscalationWindowMs;
    const entries = (this._mediumLedger.get(key) || []).filter(ts => now - ts < windowMs);
    entries.push(now);
    this._mediumLedger.set(key, entries);

    if (entries.length < this.scaling.mediumEscalationCount) {
      return {
        strikeIssued: false,
        reason: 'MEDIUM_RECORDED_BELOW_ESCALATION',
        severity: SEVERITY.MEDIUM,
        repetitions: entries.length,
        escalatesAt: this.scaling.mediumEscalationCount,
      };
    }
    // Pattern of intent — escalate. Reset the ledger so the next strike
    // requires a fresh pattern; one pattern, one strike.
    this._mediumLedger.delete(key);
    return this._issueStrike(fingerprint, nodeId, categories, result, SEVERITY.MEDIUM, entries.length);
  }

  _issueStrike(fingerprint, nodeId, categories, result, severity, repetitions = 1) {
    const strikeResult = this.strikeRegistry.issueStrike({
      hardwareFingerprint: fingerprint,
      nodeId: nodeId || fingerprint,
      reason: `DHARMA ${severity.toUpperCase()} violation: ${categories.join(', ')}`,
      attestors: [], // content moderation is host-local evidence, not mesh attestation
      evidence: {
        source: 'dharma',
        severity,
        categories,
        action: result.action ?? null,
        repetitions,
        // Content is deliberately NOT recorded — the strike proves the act,
        // it must not become a distribution channel for the harm itself.
      },
    });
    return {
      strikeIssued: strikeResult?.success === true,
      reason: strikeResult?.success ? 'STRIKE_ISSUED' : (strikeResult?.reason || 'STRIKE_REFUSED'),
      severity,
      level: strikeResult?.record?.level ?? null,
      consequences: strikeResult?.consequences ?? null,
    };
  }

  _topSeverity(violations) {
    const order = [SEVERITY.CRITICAL, SEVERITY.HIGH, SEVERITY.MEDIUM, SEVERITY.LOW];
    for (const sev of order) {
      if (violations.some(v => v.severity === sev)) return sev;
    }
    return null;
  }
}

export default DharmaStrikeBridge;
