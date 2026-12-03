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
 * Yakmesh Annex - Autonomous Network Negotiated Encrypted eXchange
 * 
 * End-to-end encrypted point-to-point communication between mesh peers using:
 * - ML-KEM768 (Kyber) for quantum-resistant key encapsulation
 * - AES-256-GCM for authenticated symmetric encryption
 * - ML-DSA-65 signatures for sender authentication
 * - Perfect forward secrecy via ephemeral key exchange
 * 
 * Key Innovation: "Changes pass through math alone"
 * - All payload transformations are cryptographically autonomous
 * - No plaintext touches the network - only ciphertext
 * - Recipients prove possession of private key to decrypt
 * - Sovereignty over your data channel
 * 
 * Use Cases:
 * - Authenticated content delivery (vs public gossip)
 * - Beacon acknowledgments with encryption
 * - App-specific private payloads
 * - Site/CDN authentication tokens
 * - Direct peer-to-peer secure messaging
 * 
 * @module mesh/annex
 * @license YakMesh-NE-1.0 (YAKMESH NETWORK ENGINE LICENSE AGREEMENT v1.0)
 * @copyright 2026 YAKMESH™ / [JGP]
 */

import { randomBytes, createCipheriv, createDecipheriv, createHash } from 'crypto';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { sha3_256 as _nobleSha3 } from '@noble/hashes/sha3.js';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { createLogger } from '../utils/logger.js';
import { jAnnexDrop } from './yakos-journal.js';
import { signatureToWire } from '../identity/node-key.js';
import { derivePhaseModulated } from '../oracle/phase-epoch.js';
import { aguwa } from './aguwa.js';

// Canonical wire-key epoch — FIXED 6h cadence. Do NOT use getCurrentEpoch()
// here: it follows the node's trust-scaled epochDurationHours (1/2/6/12h via
// setTimeSourceConfig), so two healthy peers can disagree on the epoch number
// and never derive the same wire key. Observed live: one node at 'gps' (2h)
// vs a booting peer still at 'ntp'/'unsync' (6h/12h) → total decrypt failure.
const ANNEX_WIRE_EPOCH_MS = 6 * 60 * 60 * 1000;

// ACCEL: Hardware-accelerated crypto (native SHA3, native KEM via liboqs/AVX-512)
import { sha3_256, mlKem768Keygen, mlKem768Encapsulate, mlKem768Decapsulate } from '../utils/accel.js';

// PRAHARI: Mesh-Consensus Entropy Engine (replaces STEADYWATCH)
import { getHybridSeed, seedStore as steadywatchStore } from '../security/prahari.js';
// Note: `steadywatchStore` alias preserved so existing code checking
// `steadywatchStore.initialized` continues to work unchanged.

// ═══ TRIBHUJ — Balanced ternary for channel lifecycle ═══
// POSITIVE: ESTABLISHED (secure channel active)
// NEUTRAL:  NEGOTIATING (key exchange in progress)
// NEGATIVE: CLOSED (session terminated or expired)
import { POSITIVE, NEUTRAL, NEGATIVE } from '../oracle/tribhuj.js';

/** ANNEX channel lifecycle states (TRIBHUJ trits) */
export const ChannelState = Object.freeze({
  CLOSED: NEGATIVE,       // -1: Session terminated or expired
  NEGOTIATING: NEUTRAL,   //  0: Key exchange in progress
  ESTABLISHED: POSITIVE,  // +1: Secure channel active
});

/** Extract unique peer suffix from nodeId (e.g. 'node-net-name-pq-kEEU' → 'kEEU') */
const peerTag = (id) => id?.split('-pq-').pop() || id?.slice?.(-8) || String(id);

const log = createLogger('mesh:annex');

const ANNEX_CONFIG = {
  // Encryption
  symmetricAlgorithm: 'aes-256-gcm',
  nonceSize: 12,
  authTagLength: 16,

  // Key derivation
  keyDerivationSalt: 'YAKMESH-ANNEX-2026',
  contextSeparator: ':',

  // Session management
  sessionTimeout: 3600000,       // 1 hour session lifetime
  rekeyInterval: 1800000,        // proactive KEM rekey at half-life — bounds base-secret exposure
  replayWindow: 64,              // sliding window for dual-wire reorder tolerance

  // Message types
  messageTypes: {
    KEY_EXCHANGE: 'annex:key_exchange',
    KEY_RESPONSE: 'annex:key_response',
    ENCRYPTED: 'annex:encrypted',
    CLOSE: 'annex:close',
  },
};

/**
 * Encrypted message envelope - the quantum-sealed diplomatic pouch
 */
class AnnexEnvelope {
  constructor(options) {
    this.id = options.id || bytesToHex(randomBytes(16));
    this.type = options.type || ANNEX_CONFIG.messageTypes.ENCRYPTED;
    this.senderId = options.senderId;
    this.recipientId = options.recipientId;
    this.sessionId = options.sessionId;
    this.sequence = options.sequence || 0;
    this.timestamp = options.timestamp || Date.now();

    // Encrypted payload components
    this.nonce = options.nonce || null;
    this.ciphertext = options.ciphertext || null;
    this.authTag = options.authTag || null;

    // Key exchange components (only for key exchange messages)
    this.kemCiphertext = options.kemCiphertext || null;
    this.kemPublicKey = options.kemPublicKey || null;

    // Signature (ML-DSA-65)
    this.signature = options.signature || null;
  }

  /**
   * Compute hash for signing
   */
  getSigningPayload() {
    return JSON.stringify({
      id: this.id,
      type: this.type,
      senderId: this.senderId,
      recipientId: this.recipientId,
      sessionId: this.sessionId,
      sequence: this.sequence,
      timestamp: this.timestamp,
      nonce: this.nonce,
      ciphertext: this.ciphertext,
      authTag: this.authTag,
      kemCiphertext: this.kemCiphertext,
      kemPublicKey: this.kemPublicKey,
    });
  }

  /**
   * Serialize for transport
   */
  toJSON() {
    return {
      id: this.id,
      type: this.type,
      senderId: this.senderId,
      recipientId: this.recipientId,
      sessionId: this.sessionId,
      sequence: this.sequence,
      timestamp: this.timestamp,
      nonce: this.nonce,
      ciphertext: this.ciphertext,
      authTag: this.authTag,
      kemCiphertext: this.kemCiphertext,
      kemPublicKey: this.kemPublicKey,
      signature: this.signature,
    };
  }

  static fromJSON(data) {
    return new AnnexEnvelope(data);
  }
}

/**
 * An annexed territory - a secure session with a single peer
 */
class AnnexSession {
  constructor(options) {
    this.sessionId = options.sessionId || bytesToHex(randomBytes(16));
    this.localNodeId = options.localNodeId;
    this.remoteNodeId = options.remoteNodeId;
    this.initiator = options.initiator || false;

    // Key material
    this.kemKeyPair = null;      // Our ephemeral KEM key pair
    this.sharedSecret = null;    // Derived shared secret
    this.encryptionKey = null;   // Current symmetric key
    this.pendingEncryptionKey = null; // Future key awaiting implicit ack (bootstrap→KEM upgrade only)
    this.bootstrapped = false;   // JHILKE: true if using deterministic bootstrap key (not yet KEM-backed)
    this.sendSequence = 0;       // Outbound message counter
    this.recvSequence = -1;      // Inbound message counter (-1 so first msg seq 0 passes)
    this.messageCount = 0;       // Total messages with current key

    // State
    this.established = false;
    this.channelState = ChannelState.NEGOTIATING;  // TRIBHUJ trit lifecycle
    this.createdAt = Date.now();
    this.lastActivity = Date.now();
    this.lastRekey = null;
  }

  /**
   * Generate ephemeral KEM key pair for this session.
   * 
   * ACCEL: Routes through mlKem768Keygen() for native liboqs AVX-512 NTT
   * acceleration when available (previously called noble directly — bypassed ACCEL).
   * 
   * PRAHARI: If entropy pool is initialized, uses hybrid entropy:
   *   hybridSeed = SHA3(poolSlot || EXPAND) ⊕ randomBytes(64)
   * Two-source extractor: even if one source is compromised, keys are safe.
   */
  async generateKeyPair() {
    // PRAHARI hybrid seed (pool + CSPRNG) or pure CSPRNG fallback
    const seed = steadywatchStore.initialized
      ? getHybridSeed()
      : randomBytes(64);

    // Route through ACCEL for native liboqs/AVX-512 acceleration
    this.kemKeyPair = await mlKem768Keygen(seed);
    return bytesToHex(this.kemKeyPair.publicKey);
  }

  /**
   * Complete key exchange as initiator (encapsulate with peer's public key)
   */
  encapsulate(peerPublicKey, { defer = false } = {}) {
    const publicKeyBytes = hexToBytes(peerPublicKey);
    const result = mlKem768Encapsulate(publicKeyBytes);

    this.sharedSecret = result.sharedSecret;
    const newKey = this._deriveEncryptionKey();

    if (defer && this.encryptionKey) {
      // Rekey responder: store new key as pending, keep current active.
      // PFS-safe: we only hold the FUTURE key, never the past key.
      // Activation happens implicitly when we receive a message encrypted
      // with the new key (see decrypt()).
      this.pendingEncryptionKey = newKey;
    } else {
      // Initial handshake or initiator: switch immediately
      this.encryptionKey = newKey;
      this._sendKeyEpoch = -1; // base changed — invalidate send cache
    }
    this.established = true;
    this.channelState = ChannelState.ESTABLISHED;
    this.lastRekey = Date.now();

    return bytesToHex(result.cipherText);
  }

  /**
   * Complete key exchange as responder (decapsulate received ciphertext)
   */
  decapsulate(ciphertext) {
    if (!this.kemKeyPair) {
      throw new Error('No key pair generated');
    }

    const ciphertextBytes = hexToBytes(ciphertext);
    this.sharedSecret = mlKem768Decapsulate(ciphertextBytes, this.kemKeyPair.secretKey);

    // Zero ephemeral KEM secret key — shared secret is extracted, secret key is
    // no longer needed. Minimizes exposure window if memory is later compromised.
    if (this.kemKeyPair.secretKey instanceof Uint8Array) {
      this.kemKeyPair.secretKey.fill(0);
    }
    this.kemKeyPair = null; // Release reference entirely

    // Bootstrap→KEM upgrade bridge: briefly retain old key for in-flight messages.
    // The responder still encrypts with bootstrap key until implicit ack arrives.
    // Without this bridge, those in-flight messages cause AEAD auth failures.
    // Auto-expires after 5s — NOT a permanent "previous key" (PFS preserved).
    if (this.encryptionKey) {
      this._transitionKey = this.encryptionKey;
      this._transitionKeyTimer = setTimeout(() => {
        this._transitionKey = null;
        this._transitionKeyTimer = null;
      }, 5000);
    }

    // Initiator receiving KEY_RESPONSE: switch immediately to KEM key.
    // The initiator is always "first mover" — its next message triggers
    // the responder to promote pendingEncryptionKey.
    this.encryptionKey = this._deriveEncryptionKey();
    this._sendKeyEpoch = -1; // base changed — invalidate send cache
    this.pendingEncryptionKey = null; // Clear any pending state
    this.established = true;
    this.channelState = ChannelState.ESTABLISHED;
    this.lastRekey = Date.now();

    return true;
  }

  /**
   * Encrypt a message for this session
   */
  encrypt(plaintext) {
    if (!this.established || !this.encryptionKey) {
      throw new Error('Session not established');
    }

    const nonce = randomBytes(ANNEX_CONFIG.nonceSize);
    const cipher = createCipheriv(
      ANNEX_CONFIG.symmetricAlgorithm,
      this._sendKey(),
      nonce,
      { authTagLength: ANNEX_CONFIG.authTagLength }
    );

    // Include sequence number in AAD for replay protection
    const aad = Buffer.from(`${this.sessionId}:${this.sendSequence}`);
    cipher.setAAD(aad);

    const data = typeof plaintext === 'string' ? plaintext : JSON.stringify(plaintext);
    const encrypted = Buffer.concat([
      cipher.update(data, 'utf8'),
      cipher.final(),
    ]);

    this.sendSequence++;
    this.messageCount++;
    this.lastActivity = Date.now();

    return {
      nonce: nonce.toString('hex'),
      ciphertext: encrypted.toString('hex'),
      authTag: cipher.getAuthTag().toString('hex'),
      sequence: this.sendSequence - 1,
    };
  }

  /**
   * Decrypt a message for this session
   */
  /**
   * Decrypt with a specific key (internal helper)
   */
  _decryptWithKey(key, encryptedData, expectedSequence, sessionId = this.sessionId) {
    const nonce = Buffer.from(encryptedData.nonce, 'hex');
    const ciphertext = Buffer.from(encryptedData.ciphertext, 'hex');
    const authTag = Buffer.from(encryptedData.authTag, 'hex');

    const decipher = createDecipheriv(
      ANNEX_CONFIG.symmetricAlgorithm,
      key,
      nonce,
      { authTagLength: ANNEX_CONFIG.authTagLength }
    );

    const aad = Buffer.from(`${sessionId}:${expectedSequence}`);
    decipher.setAAD(aad);
    decipher.setAuthTag(authTag);

    const decrypted = Buffer.concat([
      decipher.update(ciphertext),
      decipher.final(),
    ]);

    return decrypted.toString('utf8');
  }

  decrypt(encryptedData, expectedSequence) {
    if (!this.established || !this.encryptionKey) {
      throw new Error('Session not established');
    }

    // Replay protection — sliding window, not strict +1 ordering.
    // Dual-wire peers share ONE forward-moving send counter across two
    // sockets with different latencies: whichever wire is faster wins,
    // and the slower wire's earlier sequences legitimately arrive late.
    // Accept unseen sequences inside the window (the loser agrees);
    // reject only true duplicates and packets too old to be reordering.
    if (typeof expectedSequence !== 'number') {
      throw new Error(`Replay detected: sequence ${expectedSequence} <= ${this.recvSequence}`);
    }
    this._seenSeqs ||= new Set();
    const forward = expectedSequence > this.recvSequence;
    if (!forward) {
      if (this._seenSeqs.has(expectedSequence)) {
        throw new Error(`Duplicate sequence ${expectedSequence} (already received)`);
      }
      if (expectedSequence <= this.recvSequence - ANNEX_CONFIG.replayWindow) {
        throw new Error(`Stale sequence ${expectedSequence} << ${this.recvSequence}`);
      }
    }

    const accept = (result, recordSeq = true) => {
      // Transition-key decryptions belong to the REPLACED session's sequence
      // space — recording them here would mark the new session's own early
      // sequences as duplicates (both spaces start at 0).
      if (!recordSeq) {
        this.lastActivity = Date.now();
        return result;
      }
      if (forward) this.recvSequence = expectedSequence;
      this._seenSeqs.add(expectedSequence);
      if (this._seenSeqs.size > ANNEX_CONFIG.replayWindow * 2) {
        const floor = this.recvSequence - ANNEX_CONFIG.replayWindow;
        for (const s of this._seenSeqs) {
          if (s <= floor) this._seenSeqs.delete(s);
        }
      }
      this.lastActivity = Date.now();
      return result;
    };

    // Candidate base keys × epoch window. Wire keys are epoch-derived
    // (AVOTH epoch flip): key = phaseHKDF(base, epoch). Both sides share the
    // same epoch clock, so rotation needs no round-trip; the ±1 window
    // absorbs boundary straddle. A leaked epoch key heals at the next flip.
    const epoch = this._wireEpoch();
    const candidates = [
      { base: this.encryptionKey, sessionId: this.sessionId, promote: false },
    ];
    // PENDING (future) key — implicit-ack promotion on success. Only the
    // future key is ever stored, never the past — PFS of prior traffic holds.
    if (this.pendingEncryptionKey) {
      candidates.push({ base: this.pendingEncryptionKey, sessionId: this.sessionId, promote: true });
    }
    // Bootstrap→KEM bridge — old session's base key + its sessionId (AAD
    // binds `${sessionId}:${seq}`). Phases out via its own expiry timer.
    if (this._transitionKey) {
      candidates.push({ base: this._transitionKey, sessionId: this._transitionSessionId || this.sessionId, promote: false });
    }

    let firstErr = null;
    for (const cand of candidates) {
      for (const e of [epoch, epoch - 1, epoch + 1]) {
        try {
          const result = this._decryptWithKey(
            this._epochKeyFor(cand.base, e), encryptedData, expectedSequence, cand.sessionId);
          if (cand.promote) {
            this.encryptionKey = this.pendingEncryptionKey;
            this.pendingEncryptionKey = null;
            this._sendKeyEpoch = -1; // base changed — invalidate send cache
            log.info('Rekey activated via implicit ack', { sessionId: this.sessionId?.slice(0, 16) });
          } else if (cand.base === this._transitionKey) {
            log.info('Bootstrap→KEM transition: decoded in-flight message with old key', {
              sessionId: this.sessionId?.slice(0, 16),
            });
            return accept(result, false);
          }
          return accept(result);
        } catch (err2) {
          if (!firstErr) firstErr = err2;
        }
      }
    }

    throw firstErr || new Error('Decryption failed');
  }

  /**
   * Canonical wire epoch — fixed 6h boundaries on AGUWA mesh time.
   * Overridable in tests.
   */
  _wireEpoch() {
    return Math.floor(aguwa.now() / ANNEX_WIRE_EPOCH_MS);
  }

  /**
   * Derive the wire key for a given epoch from a base secret.
   * Base = encryptionKey (KEM/bootstrap session secret); the phase flip
   * rotates it every epoch without any message exchange.
   */
  _epochKeyFor(baseKey, epoch) {
    return Buffer.from(derivePhaseModulated(
      baseKey,
      'YAKMESH-ANNEX-EPOCH-2026',
      'yakmesh-annex-epoch-key-v1',
      32,
      epoch,
    ));
  }

  /**
   * Current-epoch send key, cached per epoch flip.
   */
  _sendKey() {
    const epoch = this._wireEpoch();
    if (this._sendKeyEpoch !== epoch) {
      this._sendKeyCache = this._epochKeyFor(this.encryptionKey, epoch);
      this._sendKeyEpoch = epoch;
    }
    return this._sendKeyCache;
  }

  /**
   * Check if session has expired
   */
  isExpired() {
    return Date.now() - this.lastActivity > ANNEX_CONFIG.sessionTimeout;
  }

  /**
   * Derive symmetric encryption key from shared secret
   */
  _deriveEncryptionKey() {
    // Sort nodeIds so both sides derive the same key
    // (localNodeId and remoteNodeId are swapped between initiator/responder)
    const [first, second] = [this.localNodeId, this.remoteNodeId].sort();
    return createHash('sha3-256')
      .update(this.sharedSecret)
      .update(ANNEX_CONFIG.keyDerivationSalt)
      .update(this.sessionId)
      .update(first)
      .update(second)
      .digest();
  }
}

/**
 * ANNEX - Autonomous Network Negotiated Encrypted eXchange
 * 
 * Manages encrypted point-to-point communication channels
 * "Annex your own sovereign data territory"
 */
export class Annex {
  constructor(options) {
    this.identity = options.identity;
    this.mesh = options.mesh;
    this.sessions = new Map();   // remoteNodeId -> AnnexSession
    this.pendingHandshakes = new Map();
    this.messageHandlers = new Map();

    // Stats
    this.stats = {
      sessionsCreated: 0,
      messagesEncrypted: 0,
      messagesDecrypted: 0,
      handshakesFailed: 0,
      replaysBlocked: 0,
    };

    // Deferred message queue — buffer ANNEX messages from peers whose
    // public key hasn't arrived yet (HELLO/WELCOME still in flight).
    // Max 10 senders, 1 message per sender, 3s timeout.
    this._deferredMessages = new Map();  // senderId -> { envelope, origin, timer }
    this._maxDeferredSenders = 10;
    this._deferTimeoutMs = 3000;

    // Register mesh handler for ANNEX messages
    if (this.mesh) {
      this._registerMeshHandlers();
    }
  }

  /**
   * Create a bootstrap session with a deterministic key.
   * JHILKE derives this key from the shared code hash + both node IDs.
   * Both sides compute the same key independently.
   *
   * The bootstrap session enables encrypted communication from message #1,
   * eliminating plaintext KEM exchange. It is immediately upgraded to a
   * proper KEM-backed session with full PFS.
   */
  bootstrapSession(peerId, bootstrapKey, sessionKey = peerId) {
    // Deterministic sessionId — both sides MUST agree on AES-GCM AAD.
    // AAD = "${sessionId}:${sequence}", so random sessionId = instant auth failure.
    // sessionKey lets callers file the session under a namespaced key (e.g.
    // YAK-TUN's 'tun:<nodeId>') while keeping the REAL nodeId pair in the
    // sessionId derivation — a namespaced peerId would sort differently on
    // each side and the AAD would never match.
    const localNodeId = this.identity.identity.nodeId;
    const [first, second] = [localNodeId, peerId].sort();
    const deterministicSessionId = createHash('sha3-256')
      .update(`yakmesh-annex-bootstrap-session:${first}:${second}`)
      .digest('hex')
      .slice(0, 32); // same length as bytesToHex(randomBytes(16))

    const session = new AnnexSession({
      sessionId: deterministicSessionId,
      localNodeId,
      remoteNodeId: peerId,
    });
    session.encryptionKey = bootstrapKey;
    session._sendKeyEpoch = -1; // base set — invalidate send cache
    session.established = true;
    session.bootstrapped = true;
    session.channelState = ChannelState.ESTABLISHED;
    session.lastRekey = Date.now();

    this.sessions.set(sessionKey, session);
    this._authFailCount?.delete(sessionKey); // fresh session, fresh accounting
    log.info('JHILKE bootstrap session created (encrypted from message #1)', {
      peerId: peerTag(peerId),
      sessionId: deterministicSessionId.slice(0, 8) + '...',
    });
    return session;
  }

  /**
   * Initialize or get secure session with a peer (annex territory)
   *
   * JHILKE integration: a bootstrap session provides the initial encrypted
   * channel, but the bootstrap key is a static group key (derived from code
   * hash + buildNonce + nodeIDs) — NO forward secrecy. We must upgrade to
   * a proper KEM-backed session as soon as possible.
   */
  async openChannel(remoteNodeId, { force = false } = {}) {
    // Check for existing session (bootstrap or KEM — both are valid)
    let session = this.sessions.get(remoteNodeId);

    // Return existing KEM-backed session — it has forward secrecy.
    // `force` (periodic rekey) skips this so a fresh KEM exchange replaces
    // the base secret — epoch wire keys heal a leaked WIRE key but only a
    // new encapsulate/decapsulate heals a leaked BASE secret.
    if (!force && session && session.established && !session.bootstrapped && !session.isExpired()) {
      return session;
    }

    // Bootstrap session exists but hasn't been upgraded — trigger KEM upgrade.
    // Tie-break: only the lexicographically smaller nodeId initiates, so both
    // sides don't fire crossing KEY_EXCHANGEs. The larger side waits for the
    // exchange to arrive and responds.
    if (session && session.bootstrapped) {
      const localId = this.identity.identity.nodeId;
      if (localId > remoteNodeId) {
        log.debug('Bootstrap session exists — waiting for peer-initiated KEM upgrade', {
          peerId: peerTag(remoteNodeId),
        });
        return session;
      }
      log.debug('Bootstrap session exists — upgrading to KEM for forward secrecy', {
        peerId: peerTag(remoteNodeId),
      });
      // Fall through to create KEM session
    }

    // A handshake is already in flight — do NOT stomp pendingHandshakes.
    // A second KEM session would overwrite the map entry, and the peer's
    // KEY_RESPONSE would then decapsulate into the wrong session (implicit
    // rejection → garbage shared secret → permanent key mismatch).
    const pending = this.pendingHandshakes.get(remoteNodeId);
    if (pending?._handshakePromise) {
      log.debug('ANNEX handshake already in flight — reusing pending session', {
        peerId: peerTag(remoteNodeId),
      });
      return pending._handshakePromise;
    }

    // No session exists — create new KEM-based session (non-JHILKE fallback).
    // The pending entry + handshake promise are registered SYNCHRONOUSLY so
    // a concurrent openChannel() sees them before its first await.
    session = new AnnexSession({
      localNodeId: this.identity.identity.nodeId,
      remoteNodeId,
      initiator: true,
    });

    const handshakePromise = new Promise((resolve, reject) => {
      const timeout = setTimeout(() => {
        this.pendingHandshakes.delete(remoteNodeId);
        this.stats.handshakesFailed++;
        reject(new Error('ANNEX handshake timeout'));
      }, 30000);

      session._resolveHandshake = (establishedSession) => {
        clearTimeout(timeout);
        resolve(establishedSession);
      };

      session._rejectHandshake = (error) => {
        clearTimeout(timeout);
        this.stats.handshakesFailed++;
        reject(error);
      };
    });
    session._handshakePromise = handshakePromise;
    // .finally() returns a DERIVED promise — if the handshake times out, that
    // derived rejection is unhandled and kills the process (observed: ANNEX
    // handshake timeout → uncaught exception → node exit). Swallow it; the
    // original promise still rejects normally for real callers.
    handshakePromise.finally(() => { session._handshakePromise = null; }).catch(() => { });
    this.pendingHandshakes.set(remoteNodeId, session);

    // Generate our key pair (ACCEL: native liboqs/AVX-512, PRAHARI: quantum seed)
    const ourPublicKey = await session.generateKeyPair();

    // Send key exchange request (raw — no bootstrap session exists)
    const envelope = new AnnexEnvelope({
      type: ANNEX_CONFIG.messageTypes.KEY_EXCHANGE,
      senderId: this.identity.identity.nodeId,
      recipientId: remoteNodeId,
      sessionId: session.sessionId,
      kemPublicKey: ourPublicKey,
    });

    // Sign the envelope
    envelope.signature = signatureToWire(this.identity.sign(envelope.getSigningPayload()));

    await this._sendToMesh(remoteNodeId, envelope);

    return handshakePromise;
  }

  /**
   * Send an encrypted message through the ANNEX channel
   */
  async send(remoteNodeId, payload, options = {}) {
    // Ensure we have a session
    let session = this.sessions.get(remoteNodeId);
    if (!session || !session.established || session.isExpired()) {
      session = await this.openChannel(remoteNodeId);
    }

    // Encrypt the payload
    const encrypted = session.encrypt(payload);

    // Create envelope
    const envelope = new AnnexEnvelope({
      type: ANNEX_CONFIG.messageTypes.ENCRYPTED,
      senderId: this.identity.identity.nodeId,
      recipientId: remoteNodeId,
      sessionId: session.sessionId,
      sequence: encrypted.sequence,
      nonce: encrypted.nonce,
      ciphertext: encrypted.ciphertext,
      authTag: encrypted.authTag,
    });

    // Sign
    envelope.signature = signatureToWire(this.identity.sign(envelope.getSigningPayload()));

    // Send
    await this._sendToMesh(remoteNodeId, envelope);
    this.stats.messagesEncrypted++;

    return { sent: true, sessionId: session.sessionId, sequence: encrypted.sequence };
  }

  /**
   * Send an encrypted message pinned to a specific socket (dual-wire).
   * Bypasses mesh.sendTo's socket selection — lifeline heartbeats and
   * wire-pinned traffic must actually leave on THEIR wire; send() would
   * re-route through sendTo onto the peer's primary socket.
   * Returns false when no usable session exists (caller decides).
   */
  sendOn(remoteNodeId, payload, ws) {
    const session = this.sessions.get(remoteNodeId);
    if (!session || !session.established || session.isExpired()) return false;

    const encrypted = session.encrypt(payload);
    const envelope = new AnnexEnvelope({
      type: ANNEX_CONFIG.messageTypes.ENCRYPTED,
      senderId: this.identity.identity.nodeId,
      recipientId: remoteNodeId,
      sessionId: session.sessionId,
      sequence: encrypted.sequence,
      nonce: encrypted.nonce,
      ciphertext: encrypted.ciphertext,
      authTag: encrypted.authTag,
    });
    envelope.signature = signatureToWire(this.identity.sign(envelope.getSigningPayload()));

    // Bare wrapper — envelope.signature is mandatory-verified at the annex
    // boundary, so a wrapper hop-signature would be ~9KB of pure redundancy
    // per message. The receiver's unsigned-message gate exempts 'annex'.
    const outbound = { type: 'annex', annex: envelope.toJSON(), timestamp: Date.now() };
    ws.send(JSON.stringify(outbound));
    this.stats.messagesEncrypted++;
    return true;
  }

  /**
   * Register handler for decrypted messages
   */
  onMessage(handler) {
    const id = bytesToHex(randomBytes(8));
    this.messageHandlers.set(id, handler);
    return id;
  }

  /**
   * Remove message handler
   */
  offMessage(handlerId) {
    this.messageHandlers.delete(handlerId);
  }

  /**
   * Close ANNEX channel with peer (release territory)
   */
  async closeChannel(remoteNodeId) {
    const session = this.sessions.get(remoteNodeId);
    if (!session) return;

    // Capture the sessionId BEFORE any async work — if a reconnect races
    // us and installs a new session, we must NOT delete the replacement.
    const capturedSessionId = session.sessionId;

    // Only send CLOSE if the peer's WS is still alive — sending to a
    // disconnected peer wastes signing effort and always fails silently.
    const peer = this.mesh?.peers?.get(remoteNodeId);
    if (peer?.ws?.readyState === 1 /* WebSocket.OPEN */) {
      const envelope = new AnnexEnvelope({
        type: ANNEX_CONFIG.messageTypes.CLOSE,
        senderId: this.identity.identity.nodeId,
        recipientId: remoteNodeId,
        sessionId: session.sessionId,
      });
      envelope.signature = signatureToWire(this.identity.sign(envelope.getSigningPayload()));
      await this._sendToMesh(remoteNodeId, envelope);
    }

    // Check AGAIN after the await: if a reconnect replaced the session,
    // the current session will have a different sessionId. Only delete
    // if the session is still the one WE captured.
    const currentSession = this.sessions.get(remoteNodeId);
    if (currentSession && currentSession.sessionId === capturedSessionId) {
      currentSession.channelState = ChannelState.CLOSED;
      this.sessions.delete(remoteNodeId);
      this._clearRekeyTimer(remoteNodeId);
    } else if (currentSession) {
      log.debug('closeChannel: session replaced by reconnect — keeping new session', {
        peer: peerTag(remoteNodeId),
        oldSession: capturedSessionId.slice(0, 8),
        newSession: currentSession.sessionId.slice(0, 8),
      });
    }

    // Clean up any deferred messages from this peer
    const deferred = this._deferredMessages?.get(remoteNodeId);
    if (deferred) {
      clearTimeout(deferred.timer);
      if (deferred.onRegistered) {
        this.mesh.off('peer-registered', deferred.onRegistered);
      }
      this._deferredMessages.delete(remoteNodeId);
    }
  }

  /**
   * Get session info
   */
  getSessionInfo(remoteNodeId) {
    const session = this.sessions.get(remoteNodeId);
    if (!session) return null;

    return {
      sessionId: session.sessionId,
      established: session.established,
      channelState: session.channelState,  // TRIBHUJ trit: ESTABLISHED/NEGOTIATING/CLOSED
      createdAt: session.createdAt,
      lastActivity: session.lastActivity,
      messageCount: session.messageCount,
      isExpired: session.isExpired(),
    };
  }

  /**
   * List all active annexes (sessions)
   */
  listAnnexes() {
    const annexes = [];
    for (const [nodeId, session] of this.sessions) {
      annexes.push({
        nodeId,
        sessionId: session.sessionId,
        established: session.established,
        channelState: session.channelState,  // TRIBHUJ trit
        createdAt: session.createdAt,
        lastActivity: session.lastActivity,
        messageCount: session.messageCount,
        isExpired: session.isExpired(),
      });
    }
    return annexes;
  }

  /**
   * Get stats
   */
  getStats() {
    return {
      ...this.stats,
      activeSessions: this.sessions.size,
      pendingHandshakes: this.pendingHandshakes.size,
    };
  }

  // === Private Methods ===

  _registerMeshHandlers() {
    // ANNEX messages are routed directly by network.js _handleMessage()
    // via this.annex._handleAnnexMessage(msg.annex, senderNodeId).
    // No mesh.on('annex') registration needed — that caused double-dispatch
    // where the handler received the full signed wrapper instead of the
    // annex envelope, resulting in failed signature checks and wasted
    // deferred message slots.
  }

  async _handleAnnexMessage(envelope, origin, ws = null) {
    try {
      // Verify ML-DSA-65 signature — MANDATORY for all ANNEX messages.
      // "Changes pass through math alone" — no key, no entry.
      const peerPublicKey = this._getPeerPublicKey(envelope.senderId);

      if (!peerPublicKey) {
        // Peer's public key isn't registered yet — their HELLO/WELCOME
        // may still be in flight. Defer the message and replay it once
        // the mesh emits 'peer-registered' for this sender.
        this._deferMessage(envelope, origin, ws);
        return;
      }

      const sigPayload = AnnexEnvelope.fromJSON(envelope).getSigningPayload();
      if (!this.identity.verify(sigPayload, envelope.signature, peerPublicKey)) {
        log.warn('Invalid ML-DSA-65 signature from peer', { peerId: peerTag(envelope.senderId) });
        return;
      }

      switch (envelope.type) {
        case ANNEX_CONFIG.messageTypes.KEY_EXCHANGE:
          await this._handleKeyExchange(envelope);
          break;

        case ANNEX_CONFIG.messageTypes.KEY_RESPONSE:
          await this._handleKeyResponse(envelope);
          break;

        case ANNEX_CONFIG.messageTypes.ENCRYPTED:
          await this._handleEncrypted(envelope, ws);
          break;

        case ANNEX_CONFIG.messageTypes.CLOSE: {
          const closedSession = this.sessions.get(envelope.senderId);
          if (closedSession) closedSession.channelState = ChannelState.CLOSED;
          this.sessions.delete(envelope.senderId);
          this._clearRekeyTimer(envelope.senderId);
          log.info('Channel closed by peer', { peerId: peerTag(envelope.senderId) });
          break;
        }
      }
    } catch (err) {
      // Classify the error for actionable diagnostics
      const isAuthFailure = err.message.includes('authenticate data') || err.message.includes('Unsupported state');
      if (isAuthFailure) {
        // AES-GCM decryption failure — key mismatch, corrupted data, or stale session.
        // Log peer + session info to help diagnose which side has wrong key material.
        const session = this.sessions.get(envelope.senderId);
        log.warn('ANNEX decryption failed (key mismatch or corrupted)', {
          peer: peerTag(envelope.senderId),
          type: envelope.type,
          sessionId: session?.sessionId?.slice(0, 8),
          envSessionId: envelope.sessionId?.slice(0, 8),
          bootstrapped: session?.bootstrapped,
          sessionAge: session ? Date.now() - session.createdAt : null,
          recvSeq: session?.recvSequence,
          envelopeSeq: envelope.sequence,
        });
        jAnnexDrop('decryption failed (key mismatch)',
          `peer=${peerTag(envelope.senderId)} type=${envelope.type} sess=${session?.sessionId?.slice(0, 8)} envSess=${envelope.sessionId?.slice(0, 8)} age=${session ? Math.round((Date.now() - session.createdAt) / 1000) + 's' : '?'} recvSeq=${session?.recvSequence} envSeq=${envelope.sequence}`);

        // Stale-session recovery: a restarted peer wipes its side while we
        // keep encrypting under dead keys — without reset, every message
        // drops forever. A single failure is normal during bootstrap→KEM
        // transition; sustained failure means the session is dead.
        // Threshold: 2 consecutive failures, recovery rate-limited to 15s.
        const peerId = envelope.senderId;
        const fails = (this._authFailCount?.get(peerId) || 0) + 1;
        (this._authFailCount ??= new Map()).set(peerId, fails);
        const lastRecovery = this._lastRecovery?.get(peerId) || 0;
        if (session && fails >= 2 && Date.now() - lastRecovery > 15000) {
          (this._lastRecovery ??= new Map()).set(peerId, Date.now());
          this._authFailCount.set(peerId, 0);
          this.sessions.delete(peerId);
          this.pendingHandshakes.delete(peerId);
          this._clearRekeyTimer(peerId);
          log.warn('ANNEX session invalidated after repeated auth failures — re-handshaking', {
            peer: peerTag(peerId), failures: fails,
          });
          // Re-derive the deterministic JHILKE bootstrap session, then let
          // openChannel's nodeId tie-break drive the KEM upgrade.
          if (this.mesh?.jhilke) {
            try {
              this.bootstrapSession(peerId, this.mesh.jhilke.deriveBootstrapKey(peerId));
              this.openChannel(peerId).catch(err =>
                log.debug('ANNEX recovery re-handshake deferred', {
                  peer: peerTag(peerId), error: err.message,
                }));
            } catch (err) {
              log.debug('ANNEX recovery failed', { peer: peerTag(peerId), error: err.message });
            }
          }
        }
      } else {
        log.error('Error handling ANNEX message', { error: err.message, type: envelope.type });
      }
    }
  }

  async _handleKeyExchange(envelope) {
    log.info('Key exchange from peer (KEM)', { peerId: peerTag(envelope.senderId) });

    let session = this.sessions.get(envelope.senderId);

    if (session && session.established && !session.bootstrapped && !session.isExpired()) {
      // Already have a proper KEM session — no upgrade needed
      log.debug('KEM session already established — ignoring duplicate exchange', { peerId: peerTag(envelope.senderId) });
      return;
    }

    if (session?.bootstrapped) {
      // Bootstrap→KEM upgrade: the bootstrap key is a static group key with
      // NO forward secrecy. Complete the KEM exchange — the new session
      // replaces the bootstrap session below.
      log.info('Upgrading bootstrap session to KEM (forward secrecy)', { peerId: peerTag(envelope.senderId) });
    }

    // Create responding session (non-JHILKE path)
    session = new AnnexSession({
      sessionId: envelope.sessionId,
      localNodeId: this.identity.identity.nodeId,
      remoteNodeId: envelope.senderId,
      initiator: false,
    });

    // Generate our key pair and encapsulate with peer's public key
    await session.generateKeyPair();
    const kemCiphertext = session.encapsulate(envelope.kemPublicKey);

    // Carry the replaced session's key+sessionId as transition material —
    // AAD binds ciphertext to sessionId, so key alone can't decode
    // in-flight bootstrap messages. 5s window, PFS-preserved.
    const prev = this.sessions.get(envelope.senderId);
    if (prev?.encryptionKey) {
      session._transitionKey = prev.encryptionKey;
      session._transitionSessionId = prev.sessionId;
      session._transitionKeyTimer = setTimeout(() => {
        session._transitionKey = null;
        session._transitionSessionId = null;
        session._transitionKeyTimer = null;
      }, 5000);
    }

    // Store session
    this.sessions.set(envelope.senderId, session);
    this.stats.sessionsCreated++;
    this._armRekeyTimer(envelope.senderId);
    // Fresh session, fresh failure accounting — in-flight traffic encrypted
    // under the previous key is handled by _transitionKey, not by counting
    // auth failures that would invalidate this session seconds later.
    this._authFailCount?.delete(envelope.senderId);

    // Send response with our public key and the KEM ciphertext (raw transport)
    const response = new AnnexEnvelope({
      type: ANNEX_CONFIG.messageTypes.KEY_RESPONSE,
      senderId: this.identity.identity.nodeId,
      recipientId: envelope.senderId,
      sessionId: session.sessionId,
      kemPublicKey: bytesToHex(session.kemKeyPair.publicKey),
      kemCiphertext: kemCiphertext,
    });

    response.signature = signatureToWire(this.identity.sign(response.getSigningPayload()));
    await this._sendToMesh(envelope.senderId, response);

    log.info('Channel established with peer (KEM)', { peerId: peerTag(envelope.senderId) });
  }

  async _handleKeyResponse(envelope) {
    // KEY_RESPONSE is only used during initial handshake or bootstrap→KEM upgrade.
    // All subsequent rekeys are deterministic via JHILKE (no KEM round-trip).
    const session = this.pendingHandshakes.get(envelope.senderId);

    if (!session) {
      log.warn('Unexpected key response (no pending handshake)', { peerId: peerTag(envelope.senderId) });
      return;
    }

    // The response must answer OUR pending exchange. A superseded KEX leaves
    // a stale response in flight — decapsulating it into the newer session
    // produces an implicit-rejection garbage secret (permanent mismatch).
    if (envelope.sessionId && session.sessionId !== envelope.sessionId) {
      log.debug('Stale KEY_RESPONSE (superseded handshake) — ignoring', {
        peerId: peerTag(envelope.senderId),
      });
      return;
    }

    // Decapsulate to get shared secret
    session.decapsulate(envelope.kemCiphertext);

    // Same transition carry as the responder path — the pending session is
    // a fresh object, so decapsulate()'s own transition block sees a null
    // encryptionKey and arms nothing. Carry from the replaced session.
    const prev = this.sessions.get(envelope.senderId);
    if (prev?.encryptionKey && prev !== session) {
      session._transitionKey = prev.encryptionKey;
      session._transitionSessionId = prev.sessionId;
      session._transitionKeyTimer = setTimeout(() => {
        session._transitionKey = null;
        session._transitionSessionId = null;
        session._transitionKeyTimer = null;
      }, 5000);
    }

    // Move from pending to active
    this.pendingHandshakes.delete(envelope.senderId);
    this.sessions.set(envelope.senderId, session);
    this.stats.sessionsCreated++;
    this._armRekeyTimer(envelope.senderId);
    this._authFailCount?.delete(envelope.senderId); // fresh session, fresh accounting
    log.info('Channel established with peer (KEM)', { peerId: peerTag(envelope.senderId) });

    // Resolve the handshake promise
    if (session._resolveHandshake) {
      session._resolveHandshake(session);
    }
  }

  /**
   * Periodic KEM rekey — the only path that heals a compromised session
   * BASE secret (epoch wire-key rotation derives forward from the same
   * base). Deterministic initiator: the lexicographically smaller nodeId
   * drives the exchange, the larger side only responds — same tie-break
   * as the bootstrap→KEM upgrade, so rekeys never cross.
   */
  _armRekeyTimer(peerId) {
    (this._rekeyTimers ??= new Map());
    clearTimeout(this._rekeyTimers.get(peerId));
    const timer = setTimeout(() => {
      this._rekeyTimers.delete(peerId);
      const localId = this.identity.identity.nodeId;
      if (localId > peerId) return; // larger side waits — peer initiates
      const session = this.sessions.get(peerId);
      if (!session?.established || session.isExpired()) return;
      this.openChannel(peerId, { force: true }).catch(err =>
        log.debug('ANNEX periodic rekey failed', {
          peerId: peerTag(peerId), error: err.message,
        }));
    }, ANNEX_CONFIG.rekeyInterval);
    timer.unref?.();
    this._rekeyTimers.set(peerId, timer);
  }

  _clearRekeyTimer(peerId) {
    const t = this._rekeyTimers?.get(peerId);
    if (t) { clearTimeout(t); this._rekeyTimers.delete(peerId); }
  }

  async _handleEncrypted(envelope, ws = null) {
    let session = this.sessions.get(envelope.senderId);
    if (!session || !session.established) {
      log.warn('No session for encrypted message', { peerId: peerTag(envelope.senderId) });
      return;
    }

    // Route by envelope sessionId — AEAD binds ciphertext to sessionId, so an
    // envelope stamped for a session we no longer hold can NEVER authenticate.
    // Feeding it to the live session counts guaranteed-failures toward
    // invalidation — that was the attach-storm re-handshake loop's fuel.
    const holds = (s, id) => s?.established && (s.sessionId === id || s._transitionSessionId === id);
    if (envelope.sessionId && !holds(session, envelope.sessionId)) {
      // The deterministic bootstrap sessionId is shared between the mesh
      // session and the 'tun:<id>' session — a tun-keyed envelope arriving
      // on the mesh path is legitimate; try the namespaced session.
      const tunSession = this.sessions.get(`tun:${envelope.senderId}`);
      if (holds(tunSession, envelope.sessionId)) {
        session = tunSession;
      } else {
        this.stats.staleEnvelopes = (this.stats.staleEnvelopes || 0) + 1;
        log.debug('Envelope for replaced/unknown session dropped', {
          peer: peerTag(envelope.senderId),
          envSessionId: envelope.sessionId.slice(0, 8),
          sessionId: session.sessionId?.slice(0, 8),
        });
        jAnnexDrop('stale/unknown-session envelope dropped',
          `peer=${peerTag(envelope.senderId)} envSess=${envelope.sessionId.slice(0, 8)} curSess=${session.sessionId?.slice(0, 8)}`);
        return;
      }
    }

    let plaintext;
    let payload;
    try {
      // Decrypt
      plaintext = session.decrypt(
        {
          nonce: envelope.nonce,
          ciphertext: envelope.ciphertext,
          authTag: envelope.authTag,
        },
        envelope.sequence
      );

      this.stats.messagesDecrypted++;
      this._authFailCount?.delete(envelope.senderId);

      // Parse and dispatch to handlers
      try {
        payload = JSON.parse(plaintext);
      } catch {
        payload = plaintext;
      }

      // JHILKE: Intercept secure ANNEX control messages routed through
      // the encrypted channel (bootstrap upgrade, encrypted rekey, etc.)
      if (payload && payload._annexControl) {
        await this._handleAnnexControl(payload._annexControl, envelope.senderId);
        return;
      }

      // Dispatch to handlers — ws is the socket the frame actually
      // arrived on (dual-wire: may be the lifeline, not peer.ws).
      for (const handler of this.messageHandlers.values()) {
        try {
          await handler({
            from: envelope.senderId,
            sessionId: envelope.sessionId,
            payload,
            timestamp: envelope.timestamp,
            ws,
          });
        } catch (err) {
          log.error('Handler error', { error: err.message });
        }
      }
    } catch (err) {
      // SessionId ambiguity: the deterministic bootstrap sessionId is shared
      // between the mesh session and 'tun:<id>' session (same sorted-nodeId
      // derivation) while their base keys are domain-separated. If the
      // envelope's sessionId also matches the tun session, it may have been
      // keyed under the tun base — authenticate there before failing.
      const tunSession = this.sessions.get(`tun:${envelope.senderId}`);
      if (tunSession !== session && holds(tunSession, envelope.sessionId)) {
        try {
          const alt = tunSession.decrypt(
            { nonce: envelope.nonce, ciphertext: envelope.ciphertext, authTag: envelope.authTag },
            envelope.sequence
          );
          this.stats.messagesDecrypted++;
          this._authFailCount?.delete(envelope.senderId);
          try { payload = JSON.parse(alt); } catch { payload = alt; }
          if (payload && payload._annexControl) {
            await this._handleAnnexControl(payload._annexControl, envelope.senderId);
            return;
          }
          for (const handler of this.messageHandlers.values()) {
            try { await handler({ from: envelope.senderId, sessionId: envelope.sessionId, payload, timestamp: envelope.timestamp, ws }); }
            catch (herr) { log.error('Handler error', { error: herr.message }); }
          }
          return;
        } catch { /* not tun-keyed either — fall through to normal handling */ }
      }
      if (err.message.includes('Replay')) {
        this.stats.replaysBlocked++;
        log.warn('Replay attack blocked', { error: err.message });
      } else if (/Duplicate|Stale/.test(err.message)) {
        // Dual-wire reorder artifacts — tolerated by design, not attacks.
        this.stats.outOfOrderDropped = (this.stats.outOfOrderDropped || 0) + 1;
        log.debug('Out-of-window envelope dropped', { error: err.message });
        jAnnexDrop('out-of-window envelope dropped', err.message);
      } else {
        throw err;
      }
    }
  }


  // KEM-based _handleRekey and _rekey REMOVED — rekeys are deterministic:
  // the wire key is derived per AVOTH phase epoch (_epochKeyFor), so both
  // nodes rotate at the same flip with no encapsulate/decapsulate dance.

  /**
   * Send an ANNEX control message.
   * With JHILKE, bootstrap sessions handle all encryption — no need to wrap
   * control messages inside encrypted payloads. Raw transport for KEM fallback.
   */
  async _sendControlSecure(remoteNodeId, controlEnvelope) {
    await this._sendToMesh(remoteNodeId, controlEnvelope);
  }

  /**
   * Handle a secure ANNEX control message received through the encrypted channel.
   * The outer AEAD encryption guarantees authenticity — no separate signature
   * check needed (only the session peer could have encrypted it).
   */
  async _handleAnnexControl(controlData, senderId) {
    log.debug('Processing secure ANNEX control', {
      type: controlData.type,
      from: peerTag(senderId),
    });

    switch (controlData.type) {
      case ANNEX_CONFIG.messageTypes.KEY_EXCHANGE:
        await this._handleKeyExchange(controlData);
        break;
      case ANNEX_CONFIG.messageTypes.KEY_RESPONSE:
        await this._handleKeyResponse(controlData);
        break;
      case ANNEX_CONFIG.messageTypes.CLOSE: {
        const closedSession = this.sessions.get(controlData.senderId);
        if (closedSession) closedSession.channelState = ChannelState.CLOSED;
        this.sessions.delete(controlData.senderId);
        log.info('Channel closed by peer (secure)', { peerId: peerTag(controlData.senderId) });
        break;
      }
    }
  }

  async _sendToMesh(remoteNodeId, envelope) {
    if (!this.mesh) {
      throw new Error('No mesh connection');
    }

    this.mesh.sendTo(remoteNodeId, {
      type: 'annex',
      annex: envelope.toJSON(),
    });
  }

  /**
   * Buffer an ANNEX message whose sender key hasn't arrived yet.
   * Replays automatically when 'peer-registered' fires, or discards
   * after _deferTimeoutMs (preventing memory leaks from spoofed senderIds).
   */
  _deferMessage(envelope, origin, ws = null) {
    const senderId = envelope.senderId;

    // Already deferring a message from this sender — discard the older one
    if (this._deferredMessages.has(senderId)) {
      const existing = this._deferredMessages.get(senderId);
      clearTimeout(existing.timer);
      if (existing.onRegistered) {
        this.mesh.off('peer-registered', existing.onRegistered);
      }
      this._deferredMessages.delete(senderId);
    }

    // Cap total deferred senders to prevent memory abuse
    if (this._deferredMessages.size >= this._maxDeferredSenders) {
      log.debug('Deferred ANNEX queue full, dropping message from unknown peer', {
        peerId: peerTag(senderId),
        type: envelope.type,
      });
      return;
    }

    log.debug('Deferring ANNEX message until peer key arrives', {
      peerId: peerTag(senderId),
      type: envelope.type,
    });

    // Event listener: replay when peer registers
    const onRegistered = (registeredNodeId) => {
      if (registeredNodeId === senderId) {
        this._replayDeferred(senderId);
      }
    };

    // Safety timeout: if key never arrives, discard silently
    const timer = setTimeout(() => {
      if (this._deferredMessages.has(senderId)) {
        this.mesh.off('peer-registered', onRegistered);
        this._deferredMessages.delete(senderId);
        log.debug('Deferred ANNEX message expired (peer key never arrived)', {
          peerId: peerTag(senderId),
          type: envelope.type,
        });
      }
    }, this._deferTimeoutMs);

    this._deferredMessages.set(senderId, { envelope, origin, ws, timer, onRegistered });
    this.mesh.on('peer-registered', onRegistered);
  }

  /**
   * Replay a deferred ANNEX message now that the sender's key is available.
   */
  _replayDeferred(senderId) {
    const deferred = this._deferredMessages.get(senderId);
    if (!deferred) return;

    clearTimeout(deferred.timer);
    this.mesh.off('peer-registered', deferred.onRegistered);
    this._deferredMessages.delete(senderId);

    log.debug('Replaying deferred ANNEX message (peer key arrived)', {
      peerId: peerTag(senderId),
      type: deferred.envelope.type,
    });

    // Re-enter the handler — this time _getPeerPublicKey should succeed
    this._handleAnnexMessage(deferred.envelope, deferred.origin, deferred.ws).catch(err => {
      log.warn('Deferred ANNEX replay failed', { peerId: peerTag(senderId), error: err.message });
    });
  }

  _getPeerPublicKey(nodeId) {
    // Get from WS peer info first
    if (this.mesh && this.mesh.peers) {
      const peer = this.mesh.peers.get(nodeId);
      if (peer?.identity?.publicKey) return peer.identity.publicKey;
    }
    // Fallback: relay peer keys stored during signed registration
    if (this.mesh && this.mesh._relayPeerKeys) {
      const key = this.mesh._relayPeerKeys.get(nodeId);
      if (key) return key;
    }
    // Fallback: SHERPA registry (populated during relay registration)
    if (this.mesh && this.mesh.sherpa?.registry) {
      const regPeer = this.mesh.sherpa.registry.get(nodeId);
      if (regPeer?.publicKey) return regPeer.publicKey;
    }
    return null;
  }
}

// Export config for external use
export { ANNEX_CONFIG, AnnexEnvelope, AnnexSession };

export default Annex;
