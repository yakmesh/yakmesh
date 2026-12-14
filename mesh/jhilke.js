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
 * JHILKE — Just Hidden In-band Legitimate Key Exchange
 * झिल्के (jhilke) — the sound of crickets
 *
 * Like D-Day cricket clickers: a signal meaningful only to those who know.
 * Like Navajo codetalkers: a language outsiders can't parse.
 *
 * JHILKE provides two critical functions:
 *
 * 1. DETERMINISTIC BOOTSTRAP: Both nodes derive the same initial symmetric
 *    key from their shared code hash + per-build nonce. This eliminates
 *    plaintext KEM exchange — traffic is encrypted from message #1.
 *    The buildNonce (from manifest.json) makes the bootstrap key a per-build
 *    secret, not source-derivable.
 *
 * 2. FRIEND-OR-FOE VERIFICATION: Continuous peer integrity chirps sent
 *    every 30 seconds via mesh_entropy messages. Only nodes with the same
 *    codebase AND build nonce can produce/verify chirps. JHILKE emits
 *    'chirp:verified' and 'chirp:failed' events — it does NOT take
 *    punitive action. KARMA handles peer reputation consequences.
 *
 * Security properties:
 * - Bootstrap key = HKDF(SHA3(codeHash + buildNonce), sortedNodeIDs)
 * - Chirp dialect = HKDF(codeHash + buildNonce, dialectSalt)
 * - SST Fibonacci 24-cycle modulates chirp encoding (rotational variety)
 * - Only nodes from the same build can speak this language
 *
 * @module mesh/jhilke
 * @license YakMesh-NE-1.0 (YAKMESH NETWORK ENGINE LICENSE AGREEMENT v1.0)
 * @copyright 2026 YAKMESH™ Contributors
 */

import { randomBytes } from 'crypto';
import { seedStore } from '../security/prahari.js';
import { TemporalMeshEncoder, TemporalSlice } from './temporal-encoder.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { createLogger } from '../utils/logger.js';
import { EventEmitter } from 'events';

// SST Fibonacci 24-cycle for signal modulation
import { fibonacciRoot } from '../oracle/sst.js';

// AGUWA — canonical mesh time source
import { aguwa } from './aguwa.js';

// AVOTH bridge — epoch-sealed chirps (wormhole channel, pos 191).
// The pq-bridge is an integrated companion service (vendored client in
// utils/, auto-launched by start-yakmesh.bat); a degraded boot with the
// bridge unreachable sends plain chirps — presence of jseal in a
// message is the capability advertisement.
import * as avothBridge from '../utils/avoth-bridge.js';

// Phase epoch — epoch boundaries for ACT coordination
import { getCanonicalEpoch, getEpochStartTime } from '../oracle/phase-epoch.js';

const log = createLogger('mesh:jhilke');

// ═══ JHILKE Configuration ═══
const JHILKE_CONFIG = {
  // Bootstrap — deterministic key from code hash + build nonce
  bootstrapSalt: 'YAKMESH-JHILKE-BOOTSTRAP-2026',
  bootstrapInfo: 'yakmesh-jhilke-bootstrap-key-v1',

  // Dialect — steganographic chirp encoding
  dialectSalt: 'jhilke-cricket-salt-2026',
  dialectInfo: 'yakmesh-jhilke-dialect-v1',

  // Chirp parameters
  signalInfo: 'jhilke-signal-v1',
  signalSize: 8,          // 8 bytes of HKDF output per chirp
  paddingMin: 16,         // minimum random padding bytes
  paddingMax: 64,         // maximum random padding bytes

  // Timing
  chirpInterval: 30000,   // 30 seconds — matches gossip HELLO cadence
  tickTolerance: 1,       // ±1 tick tolerance for chirp verification
  maxDynamicTicks: 5,     // hard cap on drift-widened tolerance — bounds replay window

  // Entropy cargo — mesh traffic riding the entropy cover channel.
  // Cargo only lands from chirp-verified senders: the dialect IS the auth.
  cargoMaxBytes: 196608,  // 192KB serialized cap — under the ANNEX wire limit

  // TME-sliced oversize cargo — payloads beyond a producer's budget don't
  // drop; they queue as temporal-hash-chained slices that ride consecutive
  // chirps (cargo.tme) and reassemble receiver-side into the same
  // 'cargo:<key>' event. Size stops being a wire constraint.
  tmeSliceSize: 32768,    // raw bytes per slice
  tmeSlicesPerChirp: 2,   // slices attached per chirp per peer
  tmeMaxStreamBytes: 2097152, // 2MB — bounds any single sliced payload
  tmeRecvMaxStreams: 8,   // in-flight inbound streams cap
  tmeStreamTtlMs: 15 * 60_000, // partial streams expire

  // ACT state machine timing
  actPrepareMinTicks: 3,  // Minimum ticks in PREPARE before advancing to READY
  actSwitchDelayTicks: 2, // Ticks in SWITCH before executing
  actReadyTimeoutTicks: 20, // ~10min at 30s cadence — quorum forms or the round aborts
  actExpirySlackTicks: 10,  // post-epoch slack before a stalled round is declared dead
};


// ═══════════════════════════════════════════════════════════════════════
// JHILKE Coordinator — the cricket chorus conductor
// ═══════════════════════════════════════════════════════════════════════

export class JhilkeCoordinator extends EventEmitter {
  constructor(options) {
    super();
    this.codeHash = options.codeHash;     // Oracle code hash (same for all valid nodes)
    this.nodeId = options.nodeId;         // Our node ID
    this.mesh = options.mesh;             // Mesh instance (for sendTo)
    this.buildNonce = options.buildNonce || null; // Per-build secret from manifest

    // Derived seeds (deterministic from code hash + buildNonce)
    this.dialectSeed = this._deriveDialectSeed();

    // Per-peer verification state
    this.peerState = new Map();  // peerId -> { lastVerifiedAt, consecutiveFailures, chirpsSent, chirpsVerified }

    // Chirp timer
    this._chirpTimer = null;

    // Entropy cargo producers — addCargoProducer(key, fn, {budgetBytes}).
    // Each fn(peerId) is consulted per chirp; non-null results merge into
    // one cargo object keyed by name. Receivers get 'cargo:<key>' events
    // only after the sender's chirp verifies — the dialect is the auth.
    this.cargoProducers = new Map();

    // Oversize-cargo slicing — outbound streams queue whole and emit a few
    // slices per peer per chirp; inbound streams reassemble by seq and
    // re-emit as ordinary 'cargo:<key>' events (transparent to consumers).
    this._sliceOut = [];            // [{key, sid, tot, slices, createdAt}]
    this._slicePeerProg = new Map();// peerId → {sid, next}
    this._sliceRecv = new Map();    // sid → {key, tot, parts:Map, lastSeen}

    // Stats
    this.stats = {
      bootstrapKeysDerived: 0,
      chirpsSent: 0,
      chirpsReceived: 0,
      chirpsVerified: 0,
      chirpsFailed: 0,
      sealsSent: 0,
      sealsVerified: 0,
      sealsFailed: 0,
      sealsUnverified: 0, // peer sent a seal but the bridge was unreachable
      cargoSent: 0,
      cargoReceived: 0,
      cargoDroppedOversize: 0,
    };

    log.info('JHILKE coordinator initialized', {
      dialectFingerprint: bytesToHex(this.dialectSeed).slice(0, 16) + '...',
      hasBuildNonce: !!this.buildNonce,
    });
  }

  /**
   * Shared time reference for steganographic chirp encoding/verification.
   * Uses wall-clock seconds (Unix time) so both nodes agree on the tick
   * regardless of when they started. GPS-synchronized via MA-902 Stratum 1.
   */
  _sharedTick() {
    return aguwa.tick();
  }

  // ══════════════════════════════════════════════════════════════════
  // BOOTSTRAP: Deterministic initial key from code hash + build nonce
  // "Both nodes arrive at the same conclusion because of the
  //  anchoring verification phrase" — the code hash IS the anchor.
  // ══════════════════════════════════════════════════════════════════

  /**
   * Derive a deterministic bootstrap encryption key for a peer.
   * Both nodes independently compute the SAME key because they share
   * the same code hash + buildNonce (same build = same manifest).
   *
   * IKM = SHA3(codeHash + buildNonce)   — per-build secret
   * Key = HKDF(sha3_256, IKM, sort(nodeA, nodeB), bootstrapInfo, 32)
   *
   * With buildNonce, this key is NOT publicly derivable from source code
   * alone — an attacker needs the manifest from a specific build.
   * The bootstrap key is upgraded to a proper KEM-backed key via ANNEX.
   */
  deriveBootstrapKey(peerId) {
    // IKM incorporates buildNonce — makes bootstrap key per-build secret
    const ikm = sha3_256.create()
      .update(hexToBytes(this.codeHash))
      .update(utf8ToBytes(this.buildNonce || ''))
      .digest();

    // Sort node IDs so both sides derive the same key (order-independent)
    const [first, second] = [this.nodeId, peerId].sort();
    const salt = utf8ToBytes(`${JHILKE_CONFIG.bootstrapSalt}:${first}:${second}`);
    const info = utf8ToBytes(JHILKE_CONFIG.bootstrapInfo);

    const key = hkdf(sha3_256, ikm, salt, info, 32);

    this.stats.bootstrapKeysDerived++;
    log.debug('Bootstrap key derived (code hash + build nonce)', {
      peer: peerId.slice(0, 16),
      keyFingerprint: bytesToHex(key).slice(0, 8) + '...',
    });

    return Buffer.from(key);
  }

  // ══════════════════════════════════════════════════════════════════
  // DIALECT: Steganographic chirp encoding
  // Only nodes from the same build can speak this language.
  // ══════════════════════════════════════════════════════════════════

  _deriveDialectSeed() {
    // Incorporate buildNonce into dialect — different builds = different language
    const ikm = sha3_256.create()
      .update(hexToBytes(this.codeHash))
      .update(utf8ToBytes(this.buildNonce || ''))
      .digest();
    const salt = utf8ToBytes(JHILKE_CONFIG.dialectSalt);
    const info = utf8ToBytes(JHILKE_CONFIG.dialectInfo);
    return hkdf(sha3_256, ikm, salt, info, 32);
  }

  /**
   * Generate a friend-or-foe chirp for a specific peer at a given tick.
   * The chirp is an 8-byte HKDF output that encodes:
   *   - both node IDs (order-sorted for determinism)
   *   - current tick
   *   - SST Fibonacci 24-cycle position (rotational modulation)
   *
   * Only nodes sharing the dialect seed can produce or verify this chirp.
   */
  _generateChirp(peerId, tick) {
    const [first, second] = [this.nodeId, peerId].sort();

    // SST modulation: Fibonacci 24-cycle digital root at this tick
    const fibPos = tick % 24;
    const fibRoot = fibonacciRoot(fibPos);

    const context = utf8ToBytes(
      `${first}:${second}:${tick}:${fibPos}:${fibRoot}`
    );

    return hkdf(sha3_256, this.dialectSeed, context,
      utf8ToBytes(JHILKE_CONFIG.signalInfo), JHILKE_CONFIG.signalSize);
  }

  /**
   * Verify an incoming chirp from a peer.
   * Tick tolerance is DYNAMIC — computed from three sources:
   *   1. MANI trust-level tolerance (precision of each node's time source)
   *   2. Clock drift tolerance (our correctionMs = system clock offset from GPS)
   *   3. Static floor (±1 tick minimum)
   *
   * MANI tolerance alone is insufficient: two GPS nodes (±500ms precision each)
   * can still have system clocks seconds apart. The correctionMs-based term
   * accounts for actual clock drift that Kuramoto hasn't yet converged.
   *
   * Trivial for nodes sharing the dialect, impossible without it.
   */
  _verifyChirp(peerId, signalBytes, currentTick) {
    const signalHex = bytesToHex(signalBytes);

    // Source 1: MANI trust-level tolerance (precision-based)
    const maniToleranceMs = aguwa.getToleranceForPeer(peerId);

    // Source 2: Clock drift — if our correctionMs is large, our ticks can
    // diverge from a peer whose correction differs. Add margin for the
    // peer's potential correction + network propagation.
    const driftToleranceMs = Math.abs(aguwa._correctionMs) + 2000;

    // Use the larger of MANI precision vs actual drift — but cap the
    // window. Without the cap, a large _correctionMs widens the chirp
    // replay window arbitrarily (e.g. 60s skew = ±62 valid ticks).
    // A node whose clock is really that far off SHOULD fail chirps —
    // that is honest signal for KARMA, not something to paper over.
    const toleranceMs = Math.max(maniToleranceMs, driftToleranceMs);
    const dynamicTicks = Math.ceil(toleranceMs / 1000);
    const tolerance = Math.min(
      Math.max(JHILKE_CONFIG.tickTolerance, dynamicTicks),
      JHILKE_CONFIG.maxDynamicTicks
    );

    for (let offset = -tolerance; offset <= tolerance; offset++) {
      const testTick = currentTick + offset;
      if (testTick < 0) continue;

      const expected = this._generateChirp(peerId, testTick);
      if (bytesToHex(expected) === signalHex) {
        return { valid: true, tick: testTick, offset };
      }
    }

    return { valid: false };
  }


  // ══════════════════════════════════════════════════════════════════
  // FRIEND-OR-FOE: Continuous peer integrity verification
  // ══════════════════════════════════════════════════════════════════

  /**
   * Start the chirp loop (30-second heartbeat for friend-or-foe verification)
   */
  start() {
    if (this._chirpTimer) return;
    this._chirpTimer = setInterval(() => this._chirpTick(), JHILKE_CONFIG.chirpInterval);
    log.info('JHILKE chirp loop started (crickets chirping every 30s)');
  }

  /**
   * Stop the chirp loop and clean up peer state
   */
  stop() {
    if (this._chirpTimer) {
      clearInterval(this._chirpTimer);
      this._chirpTimer = null;
    }
    this._cleanupACT();
    this._actState = null;
    this._actPeerStates = null;
    this.peerState.clear();
    log.info('JHILKE chirp loop stopped');
  }

  /**
   * Register a cargo producer. fn(peerId) is consulted once per chirp per
   * peer; a non-null result merges into that chirp's cargo under `key`,
   * dropped if it exceeds budgetBytes serialized. Receivers get
   * 'entropy:cargo' (raw) and 'cargo:<key>' (per-key) only after the
   * sender's chirp verifies — cargo is mesh-internal by construction.
   */
  addCargoProducer(key, fn, { budgetBytes = 65536 } = {}) {
    if (typeof key !== 'string' || !key || typeof fn !== 'function') return;
    this.cargoProducers.set(key, { fn, budgetBytes });
  }

  removeCargoProducer(key) {
    this.cargoProducers.delete(key);
  }

  /** Build this chirp's cargo for a peer — merged keyed producers. */
  _buildCargo(peerId) {
    if (this.cargoProducers.size === 0 && this._sliceOut.length === 0) return null;
    let cargo = null, bytes = 0;
    for (const [key, p] of this.cargoProducers) {
      let v;
      try { v = p.fn(peerId); } catch { continue; }
      if (v == null) continue;
      const size = JSON.stringify(v).length;
      if (size > p.budgetBytes || bytes + size > JHILKE_CONFIG.cargoMaxBytes) {
        // Oversize doesn't drop — it slices into TME frames and rides
        // consecutive chirps. Small producers keep flowing meanwhile.
        this._enqueueTmeStream(key, v);
        continue;
      }
      (cargo ??= {})[key] = v;
      bytes += size;
    }
    // Attach pending slices — bounded share of the frame so small keys
    // still flow alongside a stream in progress.
    const tme = this._nextTmeSlices(peerId, JHILKE_CONFIG.cargoMaxBytes - bytes);
    if (tme?.length) (cargo ??= {}).tme = tme;
    return cargo;
  }

  /** Queue an oversized cargo value as a TME slice stream. */
  _enqueueTmeStream(key, v) {
    const json = JSON.stringify(v);
    if (json.length > JHILKE_CONFIG.tmeMaxStreamBytes) return;
    if (this._sliceOut.length >= 8) return; // outbound backpressure bound
    try {
      const enc = new TemporalMeshEncoder();
      const { streamId, slices } = enc.encode(json, { sliceSize: JHILKE_CONFIG.tmeSliceSize });
      this._sliceOut.push({
        key, sid: streamId, tot: slices.length, slices, createdAt: Date.now(),
      });
    } catch (e) {
      log.warn('TME cargo slice encode failed', { key, error: e.message });
    }
  }

  /** Next few slices for a peer, within remaining frame bytes. Per-peer
   *  progress resumes mid-stream; a stream retires once every connected
   *  peer has it whole (or on age/bounds — delivery stays best-effort). */
  _nextTmeSlices(peerId, roomBytes) {
    const out = [];
    const now = Date.now();
    while (this._sliceOut.length &&
           (now - this._sliceOut[0].createdAt > JHILKE_CONFIG.tmeStreamTtlMs)) {
      this._sliceOut.shift();
    }
    const stream = this._sliceOut[0];
    if (!stream || roomBytes <= 0) return out;

    let prog = this._slicePeerProg.get(peerId);
    if (!prog || prog.sid !== stream.sid) {
      prog = { sid: stream.sid, next: 0 };
      this._slicePeerProg.set(peerId, prog);
    }
    while (out.length < JHILKE_CONFIG.tmeSlicesPerChirp && prog.next < stream.tot) {
      const frame = { k: stream.key, tot: stream.tot, s: stream.slices[prog.next] };
      if (JSON.stringify(frame).length > roomBytes) break;
      out.push(frame);
      prog.next++;
    }
    // Retire the head stream when every connected peer holds it whole.
    const peers = this.mesh?.peers ? [...this.mesh.peers.keys()] : [];
    if (peers.length && peers.every(p => {
      const q = this._slicePeerProg.get(p);
      return q?.sid === stream.sid && q.next >= stream.tot;
    })) {
      this._sliceOut.shift();
    }
    return out;
  }

  /** Inbound slice frames — validate hash chain, reassemble, re-emit as
   *  'cargo:<key>' once the stream completes. Partial streams are
   *  bounded and expire; corrupt slices never reach consumers. */
  _recvTmeSlices(fromPeerId, frames) {
    if (!Array.isArray(frames)) return;
    const now = Date.now();
    for (const f of frames.slice(0, JHILKE_CONFIG.tmeSlicesPerChirp + 2)) {
      let slice;
      try { slice = TemporalSlice.deserialize(f.s); } catch { continue; }
      if (typeof f.k !== 'string' || typeof f.tot !== 'number' ||
          f.tot < 1 || f.tot > 256) continue;
      let st = this._sliceRecv.get(slice.streamId);
      if (!st) {
        if (this._sliceRecv.size >= JHILKE_CONFIG.tmeRecvMaxStreams) continue;
        st = { key: f.k, tot: f.tot, parts: new Map(), lastSeen: now };
        this._sliceRecv.set(slice.streamId, st);
      }
      if (st.key !== f.k || st.tot !== f.tot) continue; // sid reuse/reshape guard
      st.parts.set(slice.sequenceNumber, slice.data);
      st.lastSeen = now;
      if (st.parts.size >= st.tot) {
        const buf = Buffer.concat(
          [...Array(st.tot).keys()].map(i => st.parts.get(i) || Buffer.alloc(0)));
        this._sliceRecv.delete(slice.streamId);
        let payload;
        try { payload = JSON.parse(buf.toString('utf8')); } catch { continue; }
        this.emit(`cargo:${st.key}`, fromPeerId, payload);
      }
    }
    // Expire stale partial streams
    for (const [sid, st] of this._sliceRecv) {
      if (now - st.lastSeen > JHILKE_CONFIG.tmeStreamTtlMs) this._sliceRecv.delete(sid);
    }
  }

  /**
   * Handle incoming mesh_entropy message — verify friend-or-foe chirp.
   * Async: when the message carries a jseal, the sealed AVOTH digest is
   * verified through the pq-bridge (one localhost call, 30s cadence).
   * The HKDF chirp remains the authoritative friend-or-foe check; the
   * seal adds epoch binding + AVOTH attestation when both sides have it.
   */
  async handleIncoming(fromPeerId, message) {
    if (!message.jhilke) return;

    this.stats.chirpsReceived++;

    let signalBytes;
    try {
      signalBytes = hexToBytes(message.jhilke);
    } catch {
      return;  // Malformed hex, ignore
    }

    const result = this._verifyChirp(fromPeerId, signalBytes, this._sharedTick());

    // Ensure peer state exists
    let state = this.peerState.get(fromPeerId);
    if (!state) {
      state = { lastVerifiedAt: null, consecutiveFailures: 0, chirpsSent: 0, chirpsVerified: 0 };
      this.peerState.set(fromPeerId, state);
    }

    if (result.valid) {
      state.lastVerifiedAt = aguwa.now();
      state.consecutiveFailures = 0;
      state.chirpsVerified++;
      this.stats.chirpsVerified++;

      // Wormhole-sealed digest — epoch binding. Verified only when the
      // peer sent one AND our bridge is reachable; absent seal = peer
      // running degraded (capability-negotiated: presence is the
      // advertisement).
      let sealed = 'none';
      if (message.jseal != null && typeof message.jsealEpoch === 'number') {
        sealed = await this._verifySeal(fromPeerId, result.tick, message.jseal, message.jsealEpoch)
          .catch(() => 'error');
      }

      this.emit('chirp:verified', {
        peerId: fromPeerId, tick: result.tick, offset: result.offset, sealed,
      });

      // Entropy cargo — accepted ONLY here, inside the verified branch.
      // A failed chirp means the sender isn't speaking our dialect; its
      // cargo is dropped untouched, so cover traffic can't be poisoned
      // by outsiders — only a same-build peer can pass cargo, and its
      // envelope identity is already attested by the chirp itself.
      if (message.cargo != null) {
        if (JSON.stringify(message.cargo).length <= JHILKE_CONFIG.cargoMaxBytes) {
          this.stats.cargoReceived++;
          this.emit('entropy:cargo', fromPeerId, message.cargo);
          for (const key of Object.keys(message.cargo)) {
            if (key === 'tme') {
              this._recvTmeSlices(fromPeerId, message.cargo.tme);
            } else {
              this.emit(`cargo:${key}`, fromPeerId, message.cargo[key]);
            }
          }
        } else {
          this.stats.cargoDroppedOversize++;
        }
      }

      log.trace('JHILKE chirp verified (friend)', {
        peer: fromPeerId.slice(0, 16),
        tick: result.tick,
        offset: result.offset,
        sealed,
      });
    } else {
      state.consecutiveFailures++;
      this.stats.chirpsFailed++;

      this.emit('chirp:failed', { peerId: fromPeerId, consecutiveFailures: state.consecutiveFailures });

      log.warn('JHILKE chirp failed (foe?)', {
        peer: fromPeerId.slice(0, 16),
        consecutiveFailures: state.consecutiveFailures,
      });
    }
  }

  /**
   * Verify a wormhole-sealed chirp digest.
   * seal = sealFromContext(`JHILKE:${codeHash}:${sealEpoch}`) binds the
   * digest to this codebase AND the MANI epoch it was sealed in — a
   * replayed sealed chirp dies at the epoch boundary. The seal epoch is
   * accepted within ±1 epoch of now (30s epochs; mirrors the existing
   * bounded chirp-tick tolerance rather than widening it).
   *
   * @returns {Promise<'ok'|'unverified'|'bad'>}
   */
  async _verifySeal(peerId, tick, jsealHex, sealEpoch) {
    if (!(await avothBridge.isAvailable())) {
      this.stats.sealsUnverified++;
      return 'unverified';
    }
    const now = avothBridge.currentEpoch();
    if (Math.abs(sealEpoch - now) > 1) {
      this.stats.sealsFailed++;
      log.warn('JHILKE seal epoch out of window', {
        peer: peerId.slice(0, 16), sealEpoch, currentEpoch: now,
      });
      return 'bad';
    }
    const expectedChirp = this._generateChirp(peerId, tick);
    const seal = avothBridge.sealFromContext(`JHILKE:${this.codeHash}:${sealEpoch}`);
    const expected = await avothBridge.hashSealed(Buffer.from(expectedChirp), seal);
    if (expected && expected === jsealHex) {
      this.stats.sealsVerified++;
      return 'ok';
    }
    this.stats.sealsFailed++;
    log.warn('JHILKE seal mismatch — valid chirp, bad seal', {
      peer: peerId.slice(0, 16), sealEpoch,
    });
    return 'bad';
  }

  /**
   * Chirp tick — send friend-or-foe chirps to all connected peers.
   * Called every 30 seconds. Blends with normal mesh_entropy traffic.
   */
  _chirpTick() {
    if (!this.mesh?.peers) return;

    for (const [peerId] of this.mesh.peers) {
      this._sendChirp(peerId).catch(() => { });
    }
  }

  /**
   * Send a friend-or-foe chirp to a specific peer.
   * When the pq-bridge is up, attaches jseal — a wormhole-sealed AVOTH
   * digest of the chirp bound to the current MANI epoch.
   */
  async _sendChirp(peerId) {
    const chirp = this._generateChirp(peerId, this._sharedTick());

    let jseal = null;
    let jsealEpoch = null;
    if (await avothBridge.isAvailable().catch(() => false)) {
      jsealEpoch = avothBridge.currentEpoch();
      const seal = avothBridge.sealFromContext(`JHILKE:${this.codeHash}:${jsealEpoch}`);
      jseal = await avothBridge.hashSealed(Buffer.from(chirp), seal).catch(() => null);
      if (jseal) this.stats.sealsSent++;
      else jsealEpoch = null;
    }

    // Random padding to vary message size (camouflage) — PRAHARI sponge entropy
    const paddingRange = JHILKE_CONFIG.paddingMax - JHILKE_CONFIG.paddingMin;
    const paddingSize = JHILKE_CONFIG.paddingMin +
      (seedStore.squeeze(4, 'JHILKE-PADDING-SIZE').readUInt32BE(0) % paddingRange);
    const padding = bytesToHex(seedStore.squeeze(paddingSize, 'JHILKE-PADDING'));

    // Send as mesh_entropy — blends with normal entropy exchange traffic
    const msg = {
      type: 'mesh_entropy',
      entropy: bytesToHex(seedStore.squeeze(32, 'JHILKE-ENTROPY')),  // Genuine entropy contribution
      jhilke: bytesToHex(chirp),             // Hidden cricket chirp
      pad: padding,                           // Variable-size camouflage
      t: aguwa.now(),
    };
    if (jseal) {
      msg.jseal = jseal;                     // Wormhole-sealed chirp digest
      msg.jsealEpoch = jsealEpoch;           // MANI epoch the seal binds to
    }

    // Entropy cargo — mesh traffic rides inside the cover message. To an
    // observer this is still one periodic mesh_entropy frame; the cargo
    // is indistinguishable from the entropy/pad fields around it.
    const cargo = this._buildCargo(peerId);
    if (cargo) {
      msg.cargo = cargo;
      this.stats.cargoSent++;
    }

    this.mesh.sendTo(peerId, msg);

    this.stats.chirpsSent++;

    // Track chirps sent per peer
    let state = this.peerState.get(peerId);
    if (!state) {
      state = { lastVerifiedAt: null, consecutiveFailures: 0, chirpsSent: 0, chirpsVerified: 0 };
      this.peerState.set(peerId, state);
    }
    state.chirpsSent++;
  }

  // ══════════════════════════════════════════════════════════════════
  // ACT State Machine — PREPARE(+1) / READY(0) / SWITCH(-1)
  //
  // Documented design: website/docs/jhilke.html lines 1017-1100
  // PREPARE: node has consented to ACT, waiting for minimum ticks
  // READY:   minimum ticks elapsed, waiting for all consenting peers
  // SWITCH:  all peers ready, countdown to execution at epoch boundary
  //
  // Transitions driven by internal state only — never external signals.
  // ══════════════════════════════════════════════════════════════════

  /**
   * Begin ACT transition. Called after this node consents to an upgrade.
   * @param {number} targetEpoch - The AGUWA epoch at which to execute
   * @param {number} epochBufferN - Dynamic epoch buffer from propagation model (minimum 2)
   */
  /**
   * Abandon an in-flight ACT round — the supersession primitive. A round
   * whose proposer has issued a newer round is stale by definition: the
   * operator's newer consent is the newer truth, and a zombie PREPARE-hold
   * must not deadlock every subsequent round (round-36/37 live deadlock,
   * 2026-12-06). Caller-owned decision — this only performs the teardown.
   */
  abandonACT(reason = 'abandoned') {
    if (!this._actState) return false;
    log.warn('ACT: round abandoned', {
      reason, state: this._actState, targetEpoch: this._actTargetEpoch,
    });
    this._cleanupACT();
    this._actState = null;
    this._actPeerStates = new Map();
    return true;
  }

  beginACT(targetEpoch, epochBufferN = 2, consentCloseMs = null, actOpts = {}) {
    if (this._actState) {
      log.warn('ACT: Already in progress, ignoring duplicate beginACT');
      return;
    }

    this._actState = 'PREPARE';
    this._actTargetEpoch = targetEpoch;
    this._actEpochBuffer = epochBufferN;
    // Transfer gate (2026-12-06, round-28 design gap): SWITCH terminal used to
    // fire whether or not the package had actually arrived — a node could
    // "coordinate" into an upgrade it did not hold. Now the round carries the
    // proposal's packageHash and a completion predicate; PREPARE cannot end,
    // and peer READY does not count, until the bytes are verified-staged.
    this._actPackageHash = actOpts.packageHash || null;
    this._actTransferCheck = typeof actOpts.transferComplete === 'function' ? actOpts.transferComplete : null;
    this._actTransferDeferNoted = 0;
    // The consent window is DELIVERED in the proposal, deterministically
    // derived — never a locally-assumed constant. Peers settle on the same
    // close instant; the tick-count watchdog below is the degradation path
    // for proposals that predate window delivery.
    this._actConsentCloseMs = Number.isFinite(consentCloseMs) ? consentCloseMs : null;
    this._actPrepareTicks = 0;
    this._actPeerStates = new Map(); // peerId → 'PREPARE'|'READY'|'SWITCH'
    this._actTimer = setInterval(() => this._actTick(), JHILKE_CONFIG.chirpInterval);

    log.info('ACT: State machine started → PREPARE(+1)', {
      targetEpoch,
      epochBuffer: epochBufferN,
    });

    this.emit('act:state', this._actPayload('PREPARE'));
  }

  /**
   * act:state payload — carries this node's transfer completion declaration.
   * The package "declares complete" through the predicate the server wired in;
   * the value rides every state broadcast so peers watch it converge in real
   * time rather than inferring readiness from silence.
   */
  _actPayload(state) {
    const complete = !this._actPackageHash
      || (this._actTransferCheck ? !!this._actTransferCheck() : false);
    return {
      state,
      targetEpoch: this._actTargetEpoch,
      staged: this._actPackageHash ? (complete ? this._actPackageHash : null) : null,
    };
  }

  /**
   * Handle incoming ACT state announcement from a peer.
   * Peers broadcast their state via 'act:state' gossip topic.
   * @param {string} peerId
   * @param {Object} data - { state: 'PREPARE'|'READY'|'SWITCH', targetEpoch }
   */
  handleACTState(peerId, data) {
    if (!this._actState) return; // Not participating

    const { state, targetEpoch } = data;
    if (targetEpoch !== this._actTargetEpoch) return; // Different ACT round

    this._actPeerStates.set(peerId, { state, staged: data.staged || null });

    log.debug('ACT: Peer state update', {
      peer: peerId.slice(0, 16),
      state,
      targetEpoch,
    });

    // If we're in READY and peer just went READY, check if all peers ready
    if (this._actState === 'READY') {
      this._checkAllReady();
    }
  }

  /**
   * ACT tick — driven by JHILKE chirp timer (30s cadence).
   * State transitions happen here, driven purely by internal state.
   */
  _actTick() {
    if (!this._actState) return;

    // Window expiry — if the target epoch has passed beyond slack while
    // the round is still negotiating, coordination is meaningless:
    // executing now would desynchronize rather than coordinate. Abort so
    // a fresh round can target a live epoch.
    if (this._actState !== 'EXECUTING' &&
        getCanonicalEpoch() > this._actTargetEpoch) {
      this._actExpiryTicks = (this._actExpiryTicks || 0) + 1;
      if (this._actExpiryTicks > JHILKE_CONFIG.actExpirySlackTicks) {
        this._abortACT(`target epoch ${this._actTargetEpoch} expired (now ${getCanonicalEpoch()}) in state ${this._actState}`);
        return;
      }
    }

    switch (this._actState) {
      case 'PREPARE':
        this._actPrepareTicks++;
        if (this._actPrepareTicks >= JHILKE_CONFIG.actPrepareMinTicks) {
          // Transfer gate: minimum prepare time is necessary but not sufficient —
          // a round carrying a package cannot leave PREPARE until the bytes are
          // verified-staged locally. Loud, never silent: say what we wait for.
          if (this._actPackageHash && this._actTransferCheck && !this._actTransferCheck()) {
            this._actTransferDeferNoted++;
            if (this._actTransferDeferNoted === 1 || this._actTransferDeferNoted % 4 === 0) {
              log.warn('ACT: PREPARE held — package transfer incomplete, readiness deferred', {
                targetEpoch: this._actTargetEpoch,
                ticks: this._actPrepareTicks,
              });
            }
            this.emit('act:state', this._actPayload('PREPARE'));
            break;
          }
          // Minimum prepare time elapsed, bytes in hand → advance to READY
          this._actState = 'READY';
          log.info('ACT: PREPARE → READY(0)', {
            prepareTicks: this._actPrepareTicks,
            targetEpoch: this._actTargetEpoch,
          });
          this.emit('act:state', this._actPayload('READY'));
          this._checkAllReady();
        } else {
          this.emit('act:state', this._actPayload('PREPARE'));
        }
        break;

      case 'READY': {
        // Broadcast our READY state — waiting for peers
        this.emit('act:state', this._actPayload('READY'));
        this._actReadyTicks = (this._actReadyTicks || 0) + 1;
        // Deterministic window: when the proposal delivered consentCloseMs,
        // the quorum decision happens at that instant — every peer computes
        // the same deadline, so the mesh agrees on when a round is dead.
        if (this._actConsentCloseMs && Date.now() > this._actConsentCloseMs) {
          this._abortACT(`consent window closed (delivered ${new Date(this._actConsentCloseMs).toISOString()}) — ${this._actPeerStates.size} consenting peer(s)`);
          return;
        }
        if (!this._actConsentCloseMs && this._actReadyTicks > JHILKE_CONFIG.actReadyTimeoutTicks) {
          // The 2026-12-02 rehearsal stall: zero consenting peers meant
          // READY(0) forever — no timeout, no expiry, no abort, and the
          // one-shot proposer latch stayed consumed. A coordination round
          // that cannot form quorum must DIE so the next one can live.
          this._abortACT(`quorum timeout — ${this._actPeerStates.size} consenting peer(s) after ${this._actReadyTicks} ticks`);
          return;
        }
        this._checkAllReady();
        break;
      }

      case 'SWITCH':
        this._actSwitchTicks++;
        if (this._actSwitchTicks >= JHILKE_CONFIG.actSwitchDelayTicks) {
          // Check AGUWA order parameter — must be ≥ 0.2 before executing
          const r = aguwa.orderParameter();
          if (r >= 0.2) {
            // Wait for epoch boundary
            const currentEpoch = getCanonicalEpoch();
            if (currentEpoch >= this._actTargetEpoch) {
              log.info('ACT: SWITCH terminal — executing coordinated transition', {
                orderParameter: r.toFixed(3),
                currentEpoch,
                targetEpoch: this._actTargetEpoch,
              });
              this._actState = 'EXECUTING';
              this.emit('act:execute', { targetEpoch: this._actTargetEpoch });
              this._cleanupACT();
              return;
            }
          } else {
            log.warn('ACT: SWITCH deferred — AGUWA orderParameter too low', {
              r: r.toFixed(3),
              required: 0.2,
            });
          }
        }
        this.emit('act:state', this._actPayload('SWITCH'));
        break;
    }
  }

  /**
   * Check if all consenting peers have reached READY.
   * If so, advance to SWITCH.
   */
  _checkAllReady() {
    if (this._actState !== 'READY') return;

    // If no peers tracked yet, stay in READY
    if (this._actPeerStates.size === 0) return;

    for (const [, peer] of this._actPeerStates) {
      // Need all peers in READY or SWITCH (already past READY) — peer entries
      // are {state, staged} post transfer-gate; tolerate bare strings from
      // stale peers by treating them as unstaged (refuse, never assume).
      const peerState = typeof peer === 'string' ? peer : peer.state;
      if (peerState !== 'READY' && peerState !== 'SWITCH') return;
      // The mesh acknowledges the package declaration: a peer whose verified
      // bytes do not match the round hash is not ready, whatever its state says.
      if (this._actPackageHash) {
        const peerStaged = typeof peer === 'object' && peer ? peer.staged : null;
        if (peerStaged !== this._actPackageHash) return;
      }
    }

    // All peers ready → advance to SWITCH
    this._actState = 'SWITCH';
    this._actSwitchTicks = 0;

    log.info('ACT: READY → SWITCH(-1) — all peers ready', {
      peerCount: this._actPeerStates.size,
      targetEpoch: this._actTargetEpoch,
    });

    this.emit('act:state', this._actPayload('SWITCH'));
  }

  /**
   * Clean up ACT state machine timers and state.
   */
  /**
   * Abort the ACT round — the missing death path. Every terminal
   * failure (quorum timeout, epoch expiry) funnels here: loud log,
   * act:abort emission so the server can reset its proposer latch and
   * surface the failure, full cleanup. The state machine becomes
   * re-armable — a dead round must never block the next one.
   */
  _abortACT(reason) {
    log.warn('ACT: round ABORTED', {
      reason,
      state: this._actState,
      targetEpoch: this._actTargetEpoch,
      canonicalEpoch: getCanonicalEpoch(),
    });
    this.emit('act:abort', {
      reason,
      state: this._actState,
      targetEpoch: this._actTargetEpoch,
    });
    this._actState = null;
    this._actTargetEpoch = null;
    this._actPrepareTicks = 0;
    this._actReadyTicks = 0;
    this._actExpiryTicks = 0;
    if (this._actPeerStates) this._actPeerStates.clear();
    this._cleanupACT();
  }

  _cleanupACT() {
    if (this._actTimer) {
      clearInterval(this._actTimer);
      this._actTimer = null;
    }
    // State preserved for inspection; cleared on next stop()
  }

  /**
   * Get current ACT state (for status/diagnostics).
   * @returns {Object|null}
   */
  getACTState() {
    if (!this._actState) return null;
    return {
      state: this._actState,
      targetEpoch: this._actTargetEpoch,
      prepareTicks: this._actPrepareTicks || 0,
      switchTicks: this._actSwitchTicks || 0,
      peerStates: Object.fromEntries(this._actPeerStates || new Map()),
    };
  }

  /**
   * Clean up state for a disconnected peer
   */
  cleanupPeer(peerId) {
    this.peerState.delete(peerId);
  }

  /**
   * Get JHILKE stats
   */
  getStats() {
    return {
      ...this.stats,
      peerCount: this.peerState.size,
    };
  }
}

// Export config for testing
export { JHILKE_CONFIG };

export default JhilkeCoordinator;

