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
 * as defined by the YAKMESH NETWORK ENGINE LICENSE AGREEMENT, v. 1.0.
 *
 * "The standard is binary. The reality is ternary. The resonance is 432."
 */
/**
 * Message Validation Module
 * @module mesh/message-validator.js
 */

import { getSignatureAlgorithm } from '../security/crypto-config.js';

// stupa_receipt — DERIVED from the active cipher suite, never a chosen number
// (2026-12-08). The receipt's wire size IS crypto material, and the suite is
// configurable (ml_dsa65 ↔ ml_dsa87 in crypto-config): a static cap is how the
// ECDSA-era 8KB bucket silently became wrong and killed every delivery
// confirmation in the v3.5.30 syncplay round. The terms:
//   base+framing — payload fields (ids, timestamps, hopCount, hash) plus the
//                  outer message envelope JSON framing ≈ 1.5KB
//   e2e material — the receiver's end-to-end signature + embedded public key
//                  (delivery proof, 2026-12-08): hex(SIG) + hex(PUB)
//   hop envelope — TRIBHUJ ratchet signature + rotating pubkey + key-cert
//                  signature (sendTo/_attachTribhujCert doctrine):
//                  2×hex(SIG) + hex(PUB)
// Hex worst-case encoding is deliberate — wire encoding prefers base64 but
// decoders tolerate hex, and caps govern the worst admissible shape, not the
// typical one. ml_dsa65 evaluates to ~35KB; ml_dsa87 to ~49KB — the cap
// follows the security level automatically.
const _suite = getSignatureAlgorithm();
const _hex = (n) => n * 2; // hex worst-case wire encoding
const _SIG = _suite.lengths.signature;
const _PUB = _suite.lengths.publicKey;
const _e2eMaterial = _hex(_SIG) + _hex(_PUB);        // receiver sig + embedded pubkey
const _hopEnvelope = 2 * _hex(_SIG) + _hex(_PUB);    // ratchet sig + key-cert sig + rotating pubkey
export const STUPA_RECEIPT_CAP = 1024 + 512 + _e2eMaterial + _hopEnvelope;

export const SIZE_LIMITS = {
  maxMessageSize: 1024 * 1024,
  // Gossip carries stacked PQ material (heartbeat sig + rumor sig + TRIBHUJ
  // sig/pubkey + ANNEX envelope sig ≈ 27KB before payload) — a 64KB cap sized
  // for ECDSA-era signatures rejects legitimate signed traffic.
  // ANNEX is a container, not a content class: the type it carries lives
  // inside the ciphertext, so the envelope cap must admit the largest
  // legitimate inner payload (tme_slice/data at 512KB) plus PQ envelope
  // overhead — inner-type governance still applies post-decrypt where the
  // type is actually known. Measured against the gossip fallback instead,
  // the designed data-class allowance is unreachable through the encrypted
  // channel (2026-12-03 round-7: 451KB upgrade slices — correctly sized at
  // 8/3× + ~20KB PQ per update-transfer.js — rejected wholesale).
  // stupa_receipt: derived from the active cipher suite — see STUPA_RECEIPT_CAP above.
  maxPayloadSizes: { gossip: 256 * 1024, handshake: 8 * 1024, listing: 128 * 1024, data: 512 * 1024, tme_slice: 512 * 1024, replicate: 512 * 1024, annex: 576 * 1024, stupa: 64 * 1024, stupa_receipt: STUPA_RECEIPT_CAP },
  maxDepth: 10,
  maxArrayLength: 1000,
  maxStringLength: 100000,
};

export class MessageValidator {
  constructor(options = {}) {
    this.limits = { ...SIZE_LIMITS, ...options.limits };
    this.stats = { validated: 0, rejected: 0, rejectionReasons: new Map() };
  }

  validateRaw(rawMessage, type = 'gossip') {
    const size = typeof rawMessage === 'string' ? Buffer.byteLength(rawMessage, 'utf8') : rawMessage.length;
    // Raw pre-parse validation enforces ONLY the global transport cap.
    // Per-type governance is impossible here — the type is inside the
    // payload, and for ANNEX traffic inside the ciphertext — so applying
    // the gossip fallback at this layer made the designed data-class
    // allowance unreachable and silently annihilated bulk transfer slices
    // (2026-12-03: 450/450 TME slice frames rejected wholesale). Type-aware
    // enforcement lives in validatePayloadSize, invoked where the type is
    // actually known.
    if (size > this.limits.maxMessageSize) return this._reject('Message too large (' + size + ' > ' + this.limits.maxMessageSize + ')');
    this.stats.validated++;
    return { valid: true, size };
  }

  /**
   * Type-aware payload size governance — meaningful only where the type
   * is actually known: the plaintext structure stage and the post-decrypt
   * ANNEX dispatch. Measures the serialized plaintext envelope.
   */
  validatePayloadSize(message, type = 'gossip') {
    let size;
    try { size = JSON.stringify(message).length; } catch { return { valid: true }; }
    const typeLimit = this.limits.maxPayloadSizes[type] || this.limits.maxPayloadSizes.gossip;
    if (size > typeLimit) {
      return this._reject(type + ' payload too large (' + size + ' > ' + typeLimit + ')');
    }
    return { valid: true, size };
  }

  validateStructure(message, type = 'gossip') {
    if (message === null || message === undefined) return this._reject('Message is null or undefined');
    if (typeof message !== 'object') return this._reject('Expected object, got ' + typeof message);
    const sizeCheck = this.validatePayloadSize(message, type);
    if (!sizeCheck.valid) return sizeCheck;
    const depthCheck = this._checkDepth(message, 0, this._stringCapFor(type));
    if (!depthCheck.valid) return depthCheck;
    const requiredCheck = this._checkRequiredFields(message, type);
    if (!requiredCheck.valid) return requiredCheck;
    this.stats.validated++;
    return { valid: true };
  }

  // Type-aware string ceiling — a string can never legitimately exceed
  // the payload class its own message belongs to. The flat 100KB cap
  // made bulk-transfer ciphertext strings (one large string BY DESIGN)
  // unreachable even when the class cap admitted them — the second seam
  // of 2026-12-03 round-7.
  _stringCapFor(type) {
    return this.limits.maxPayloadSizes[type] || this.limits.maxPayloadSizes.gossip;
  }

  _checkDepth(obj, depth, stringCap = this.limits.maxStringLength) {
    if (depth > this.limits.maxDepth) return this._reject('Message nesting too deep');
    if (Array.isArray(obj)) {
      if (obj.length > this.limits.maxArrayLength) return this._reject('Array too long');
      for (const item of obj) {
        if (typeof item === 'object' && item !== null) {
          const check = this._checkDepth(item, depth + 1, stringCap);
          if (!check.valid) return check;
        }
      }
    } else if (typeof obj === 'object' && obj !== null) {
      for (const value of Object.values(obj)) {
        if (typeof value === 'string' && value.length > stringCap) return this._reject('String too long');
        if (typeof value === 'object' && value !== null) {
          const check = this._checkDepth(value, depth + 1, stringCap);
          if (!check.valid) return check;
        }
      }
    }
    return { valid: true };
  }

  _checkRequiredFields(message, type) {
    const requirements = { handshake: ['type', 'nodeId'], gossip: ['type'], listing: ['type', 'data', 'signature'], data: ['type', 'payload'] };
    const required = requirements[type] || requirements.gossip;
    for (const field of required) { if (!(field in message)) return this._reject('Missing required field: ' + field); }
    return { valid: true };
  }

  _reject(reason) {
    this.stats.rejected++;
    const count = this.stats.rejectionReasons.get(reason) || 0;
    this.stats.rejectionReasons.set(reason, count + 1);
    return { valid: false, reason };
  }

  getStats() {
    return { validated: this.stats.validated, rejected: this.stats.rejected, topReasons: [...this.stats.rejectionReasons.entries()].sort((a, b) => b[1] - a[1]).slice(0, 10) };
  }
}

export class SafeJsonParser {
  constructor(options = {}) {
    this.maxSize = options.maxSize || SIZE_LIMITS.maxMessageSize;
  }

  parse(json) {
    if (typeof json !== 'string') return { success: false, error: 'Input must be a string' };
    if (json.length > this.maxSize) return { success: false, error: 'JSON too large' };
    // Use simple string checks instead of regex — regex backtracking can DoS
    const lower = json.toLowerCase();
    if (lower.includes('__proto__') || lower.includes('constructor') && lower.includes('prototype')) {
      return { success: false, error: 'Suspicious content detected' };
    }
    try { return { success: true, data: JSON.parse(json) }; }
    catch (e) { return { success: false, error: 'JSON parse error: ' + e.message }; }
  }
}

export default MessageValidator;
