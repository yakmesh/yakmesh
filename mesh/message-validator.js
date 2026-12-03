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

export const SIZE_LIMITS = {
  maxMessageSize: 1024 * 1024,
  // Gossip carries stacked PQ material (heartbeat sig + rumor sig + TRIBHUJ
  // sig/pubkey + ANNEX envelope sig ≈ 27KB before payload) — a 64KB cap sized
  // for ECDSA-era signatures rejects legitimate signed traffic.
  maxPayloadSizes: { gossip: 256 * 1024, handshake: 8 * 1024, listing: 128 * 1024, data: 512 * 1024, tme_slice: 512 * 1024, replicate: 512 * 1024 },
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
    const depthCheck = this._checkDepth(message, 0);
    if (!depthCheck.valid) return depthCheck;
    const requiredCheck = this._checkRequiredFields(message, type);
    if (!requiredCheck.valid) return requiredCheck;
    this.stats.validated++;
    return { valid: true };
  }

  _checkDepth(obj, depth) {
    if (depth > this.limits.maxDepth) return this._reject('Message nesting too deep');
    if (Array.isArray(obj)) {
      if (obj.length > this.limits.maxArrayLength) return this._reject('Array too long');
      for (const item of obj) {
        if (typeof item === 'object' && item !== null) {
          const check = this._checkDepth(item, depth + 1);
          if (!check.valid) return check;
        }
      }
    } else if (typeof obj === 'object' && obj !== null) {
      for (const value of Object.values(obj)) {
        if (typeof value === 'string' && value.length > this.limits.maxStringLength) return this._reject('String too long');
        if (typeof value === 'object' && value !== null) {
          const check = this._checkDepth(value, depth + 1);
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
