/**
 * UPDATE TRANSFER — consented upgrade delivery over TME
 *
 * The "get the bytes" half of the update pipeline. An announcer stages
 * packages under data/packages/<hash>.zip; a node that has opted in
 * (operator accepted the offer) pulls it from the announcer.
 *
 * ARCHITECTURE (2026-12-03 rewrite — design-intent correction):
 * Bulk bytes ride TME — Temporal Mesh Encoding — the mesh's designed
 * resilient bulk substrate, NOT ad-hoc fire-and-forget messages. TME's
 * founding principle is "time IS the redundancy dimension": slices are
 * self-verifying, sequence-numbered, and hash-chained, so delivery is
 * order-independent by construction; loss is healed across time by the
 * designed restoration path — TME_RECONSTRUCT — not prevented by pacing
 * or rate limits.
 *
 * A consented upgrade gets FULL FLOW — consent IS the authorization.
 * No rate limiting applies to the transfer, ever. The previous chunked
 * fire-and-forget implementation died wholesale to reorder inversion
 * during the crypto-bound flood (measured 2026-12-03: chunks 0-109
 * arrived intact, then the stream died whole while ANNEX dropped
 * 1,100+ envelopes/minute as stale-sequence). On TME, reordering is
 * irrelevant: every slice carries its own position and proof.
 *
 * Restoration follows the established deterministic-streamId pattern
 * (as used by claim durability): the stream id is derived as
 * `upx-<transferId>` on both sides, and the fetcher heals holes with
 * TME_RECONSTRUCT carrying exactly the missing sequence numbers. The
 * reconstruction response leads with fresh metadata — so metadata loss
 * is not a special case at all, it is healed by the same path.
 *
 * Wire protocol:
 *   fetcher → announcer:  update:fetch     {transferId, packageHash}
 *   announcer → fetcher:  TME_SLICE         metadata then slices (full flow)
 *   fetcher → announcer:  TME_RECONSTRUCT   {streamId, sequences:[...]}
 *   announcer → fetcher:  update:error      {transferId, error}
 *
 * Integrity is layered: each slice self-verifies (temporalHash), the
 * chain proves ordering completeness (prevTemporalHash linkage), and the
 * fetcher verifies SHA3-256 of the assembled package against the signed
 * proposal's packageHash — end-to-end, exact bytes or failure.
 */

import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir, readFile, writeFile, copyFile } from 'node:fs/promises';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { createLogger } from './logger.js';
import { jUpdate } from '../mesh/yakos-journal.js';
import { MandalaMessageTypes } from '../mesh/network.js';

const log = createLogger('mesh:update-transfer');

// Sizing: 160KB slices → a 36MB package is 225 slices (TME cap is 256).
// Wire cost per slice ≈ 8/3×data + ~20KB PQ overhead ≈ 450KB — under the
// 1MB maxMessageSize with 2× margin. Few large slices minimize per-message
// ML-DSA sign/verify operations (the CPU inversion pressure that killed
// the flood path): 225 crypto ops for the whole transfer vs 1,798 before.
const TME_SLICE_BYTES = 160 * 1024;
const SERVE_TTL_MS = 15 * 60 * 1000;   // how long the encoded stream stays available for repair
const FETCH_DEADLINE_MS = 10 * 60 * 1000;
const REPAIR_QUIET_MS = 3000;          // silence before requesting missing slices
const REPEAT_REPAIR_MS = 6000;         // re-request cadence while holes remain

export const UPDATE_MSG = {
  FETCH: 'update:fetch',
  ERROR: 'update:error',
};

export class UpdateTransfer {
  /**
   * @param {Object} opts
   * @param {Object} opts.mesh       - MandalaNetwork (sendTo + on)
   * @param {Object} opts.tmeEncoder - TemporalMeshEncoder (the mesh's instance)
   * @param {string} opts.packageDir - dir holding staged <hash>.zip files
   * @param {string} opts.stagingDir - dir for fetched pending-update pkg
   */
  constructor({ mesh, tmeEncoder, packageDir, stagingDir }) {
    this.mesh = mesh;
    this.tmeEncoder = tmeEncoder;
    this.packageDir = packageDir;
    this.stagingDir = stagingDir;
    this._pendingFetches = new Map();  // transferId -> fetch state
    this._streamBindings = new Map();  // streamId -> transferId

    for (const t of Object.values(UPDATE_MSG)) {
      this.mesh.on(t, (msg, ws, from) => this._handle(t, msg, from));
    }
    // Parallel-track TME slices for upgrade streams. The transport's own
    // handler independently feeds the encoder (its telemetry accounting is
    // untouched); this listener gives the transfer layer its completion
    // and repair view.
    this.mesh.on(MandalaMessageTypes.TME_SLICE, (msg, ws, from) => this._handleTmeSlice(msg, from));
  }

  // ----------------------------------------------------------
  // Server side — stage + serve
  // ----------------------------------------------------------

  /**
   * Stage a package for serving: copy into packageDir keyed by sha3-256.
   * @returns {Promise<{packageHash:string, packageSize:number}>}
   */
  async stagePackage(filePath) {
    const bytes = await readFile(filePath);
    const packageHash = createHash('sha3-256').update(bytes).digest('hex');
    await mkdir(this.packageDir, { recursive: true });
    const dest = join(this.packageDir, `${packageHash}.zip`);
    if (!existsSync(dest)) await copyFile(filePath, dest);
    return { packageHash, packageSize: bytes.length };
  }

  hasPackage(packageHash) {
    return existsSync(join(this.packageDir, `${packageHash}.zip`));
  }

  _streamIdFor(transferId) {
    return `upx-${transferId}`;
  }

  async _serve(transferId, requester, packageHash) {
    const file = join(this.packageDir, `${packageHash}.zip`);
    if (!existsSync(file)) {
      this.mesh.sendTo(requester, {
        type: UPDATE_MSG.ERROR, transferId,
        error: 'package not staged on this node',
      });
      return;
    }

    const bytes = await readFile(file);
    const streamId = this._streamIdFor(transferId);
    let encoded;
    try {
      encoded = this.tmeEncoder.encode(bytes, {
        streamId,
        sliceSize: TME_SLICE_BYTES,
        baseTimestamp: BigInt(Date.now()) * 1000000n,
      });
    } catch (err) {
      this.mesh.sendTo(requester, {
        type: UPDATE_MSG.ERROR, transferId,
        error: `encode failed: ${err.message}`,
      });
      return;
    }

    // The encoder's outboundStreams registry is what the TME_RECONSTRUCT
    // handler serves from — retention IS the encoder's own design. We only
    // schedule its cleanup so repaired-but-forgotten streams don't linger.
    const cleanup = setTimeout(() => {
      this.tmeEncoder.outboundStreams?.delete(streamId);
    }, SERVE_TTL_MS);
    cleanup.unref?.();

    log.info('UPDATE: serving package over TME', {
      to: requester.slice(-8), hash: packageHash.slice(0, 12),
      slices: encoded.slices.length, bytes: bytes.length,
    });
    jUpdate('serve start', `to=${requester.slice(-8)} sha=${packageHash.slice(0, 12)} slices=${encoded.slices.length} bytes=${bytes.length} substrate=tme`);

    // Metadata first — the receiver initializes its stream from it. If it
    // is lost, restoration re-serves it: healing is the design, so no
    // defensive duplication here.
    this.mesh.sendTo(requester, {
      type: MandalaMessageTypes.TME_SLICE,
      metadata: { ...encoded.metadata, streamId },
      slice: null,
    });

    // FULL FLOW — consent is the authorization. The flood rides the primary
    // wire (the mandala path is the designed carrier), paced against socket
    // drain: the overlay is userspace, and outrunning it wedges the wire —
    // round-17 measured the death (903KB undrained queue, stale-socket
    // replacement cycles); round-36 measured it again with crypto signing
    // already exempted. bufferedAmount tracks what the kernel has not yet
    // accepted; holding it shallow keeps the wire alive, and TCP flow
    // control below that paces to the receiver's decrypt rate. The 1MB
    // pause / 256KB resume hysteresis follows the established backlog
    // threshold in mesh/network.js.
    for (let i = 0; i < encoded.slices.length; i++) {
      const sock = this.mesh.peers?.get(requester)?.ws;
      if (sock && (sock.bufferedAmount || 0) > 1048576) {
        await new Promise((resolve) => {
          const drain = setInterval(() => {
            if (sock.readyState !== 1 || (sock.bufferedAmount || 0) < 262144) {
              clearInterval(drain); clearTimeout(cap); resolve();
            }
          }, 5);
          const cap = setTimeout(() => { clearInterval(drain); resolve(); }, 5000);
        });
      }
      this.mesh.sendTo(requester, {
        type: MandalaMessageTypes.TME_SLICE,
        // encode() already returns serialized wire-form slices
        // (base64 data, hex hashes) — the form the receiver's
        // Buffer.from(slice.data,'base64') contract assembles from.
        // Calling .serialize() here threw TypeError on slice zero and
        // killed the round-19 flood invisibly (measured live 2026-12-05:
        // metadata lands, zero slices ever arrive). The reconstruct path
        // serializes because stream.slices holds RAW TemporalSlice objects
        // — the two stores differ by design.
        slice: encoded.slices[i],
      });
      if (i % 8 === 7) await new Promise(r => setImmediate(r));
    }
    jUpdate('serve dispatched', `to=${requester.slice(-8)} sha=${packageHash.slice(0, 12)} slices=${encoded.slices.length}`);
  }

  // ----------------------------------------------------------
  // Client side — fetch + verify + stage
  // ----------------------------------------------------------

  /**
   * Pull a package from a peer and verify it end-to-end.
   * @param {string} fromNodeId - announcer (or any peer staging the pkg)
   * @param {string} packageHash - expected SHA3-256 of the zip
   * @returns {Promise<{path:string, packageHash:string, size:number}>}
   */
  fetchPackage(fromNodeId, packageHash) {
    return new Promise((resolve, reject) => {
      const transferId = randomBytes(8).toString('hex');
      const streamId = this._streamIdFor(transferId);
      const state = {
        resolve, reject, fromNodeId, packageHash,
        transferId, streamId,
        slices: new Map(),   // seq -> serialized slice
        totalSlices: null,
        deadline: setTimeout(() => this._fail(transferId, 'transfer timeout'), FETCH_DEADLINE_MS),
        repairTimer: null,
      };
      this._pendingFetches.set(transferId, state);
      // Deterministic streamId binding — the claim-durability pattern:
      // both sides derive the same identity, so slices are tracked even
      // if they land before the stream's metadata does.
      this._streamBindings.set(streamId, transferId);
      this.mesh.sendTo(fromNodeId, {
        type: UPDATE_MSG.FETCH, transferId, packageHash,
      });
    });
  }

  _fail(transferId, error) {
    const st = this._pendingFetches.get(transferId);
    if (!st) return;
    clearTimeout(st.deadline);
    clearTimeout(st.repairTimer);
    this._pendingFetches.delete(transferId);
    this._streamBindings.delete(st.streamId);
    const have = st.slices.size;
    const highest = have ? Math.max(...st.slices.keys()) : -1;
    jUpdate(`fetch failed: ${error}`,
      `from=${String(st.fromNodeId).slice(-8)} received=${have}/${st.totalSlices ?? '?'} highestSeq=${highest} sha=${st.packageHash.slice(0, 12)} substrate=tme`);
    st.reject(new Error(`update fetch failed: ${error}`));
  }

  async _complete(transferId) {
    const st = this._pendingFetches.get(transferId);
    if (!st) return;
    clearTimeout(st.deadline);
    clearTimeout(st.repairTimer);
    this._pendingFetches.delete(transferId);
    this._streamBindings.delete(st.streamId);

    try {
      // Assemble in sequence order, verifying the temporal hash chain —
      // continuity proves no slice was substituted or repositioned.
      const ordered = [];
      for (let i = 0; i < st.totalSlices; i++) {
        const slice = st.slices.get(i);
        if (!slice) throw new Error(`slice ${i} missing at assembly`);
        if (i > 0) {
          const prev = st.slices.get(i - 1);
          if (slice.prevTemporalHash !== prev.temporalHash) {
            throw new Error(`temporal chain broken at slice ${i}`);
          }
        }
        ordered.push(Buffer.from(slice.data, 'base64'));
      }
      const bytes = Buffer.concat(ordered);
      const actual = createHash('sha3-256').update(bytes).digest('hex');
      if (actual !== st.packageHash) {
        throw new Error(`package hash mismatch: got ${actual.slice(0, 16)}…`);
      }
      await mkdir(this.stagingDir, { recursive: true });
      const path = join(this.stagingDir, 'package.zip');
      await writeFile(path, bytes);
      jUpdate('fetch complete', `from=${String(st.fromNodeId).slice(-8)} slices=${st.totalSlices} bytes=${bytes.length} sha=${actual.slice(0, 12)} substrate=tme`);
      st.resolve({ path, packageHash: actual, size: bytes.length });
    } catch (err) {
      st.reject(err);
    }
  }

  /**
   * Repair loop — the redundancy dimension at work. After a quiet period
   * (the initial flood has either landed or not), compute the holes and
   * heal them through the designed restoration path: TME_RECONSTRUCT
   * carrying exactly the missing sequences. The response leads with fresh
   * metadata, so this same loop heals a lost-metadata stream too — once
   * any reconstruct reply lands, totalSlices is known and convergence
   * proceeds. Repeats until complete or deadline.
   */
  _armRepair(transferId) {
    const st = this._pendingFetches.get(transferId);
    if (!st) return;
    clearTimeout(st.repairTimer);
    st.repairTimer = setTimeout(() => {
      const cur = this._pendingFetches.get(transferId);
      if (!cur) return;

      let sequences;
      if (cur.totalSlices === null) {
        // Metadata never arrived — an empty sequences set is a
        // metadata-only repair request: the response leads with fresh
        // metadata (re-initializing the stream) and re-serves nothing.
        sequences = [];
      } else {
        sequences = [];
        for (let i = 0; i < cur.totalSlices; i++) {
          if (!cur.slices.has(i)) sequences.push(i);
        }
        if (sequences.length === 0) {
          this._complete(transferId);
          return;
        }
      }

      jUpdate('fetch repair request',
        `transfer=${transferId.slice(0, 8)} missing=${cur.totalSlices === null ? 'meta' : sequences.length}/${cur.totalSlices ?? '?'} have=${cur.slices.size}`);
      this.mesh.sendTo(cur.fromNodeId, {
        type: MandalaMessageTypes.TME_RECONSTRUCT,
        streamId: cur.streamId,
        sequences,
      });
      // Keep healing on a cadence while holes remain.
      cur.repairTimer = setTimeout(() => this._armRepair(transferId), REPEAT_REPAIR_MS);
    }, REPAIR_QUIET_MS);
  }

  // ----------------------------------------------------------
  // Message routing
  // ----------------------------------------------------------

  _handleTmeSlice(msg, from) {
    if (!msg || typeof msg !== 'object') return;

    // Stream metadata — binding is by deterministic streamId, so both the
    // initial lead and any reconstruction re-lead initialize the view.
    if (msg.metadata?.streamId) {
      const transferId = this._streamBindings.get(msg.metadata.streamId);
      if (transferId) {
        const st = this._pendingFetches.get(transferId);
        if (st && from === st.fromNodeId) {
          if (st.totalSlices === null) {
            log.info('UPDATE: transfer metadata received', {
              transfer: transferId.slice(0, 8), totalSlices: msg.metadata.totalSlices,
            });
          }
          st.totalSlices = msg.metadata.totalSlices;
        }
      }
    }

    const slice = msg.slice;
    if (!slice || typeof slice.sequenceNumber !== 'number') return;
    const bound = this._streamBindings.get(slice.streamId);
    if (!bound) {
      // A slice for a stream we never opened — or whose fetch already
      // closed. Silence here was how the 2026-12-03 round-8 window stayed
      // opaque: drops must name their reason.
      log.warn('UPDATE: slice dropped — unknown stream', {
        stream: String(slice.streamId || '').slice(0, 16), seq: slice.sequenceNumber,
        from: String(from || '').slice(-8),
      });
      return;
    }
    const st = this._pendingFetches.get(bound);
    if (!st) {
      log.warn('UPDATE: slice dropped — fetch state gone', { transfer: bound.slice(0, 8), seq: slice.sequenceNumber });
      return;
    }
    if (from !== st.fromNodeId) {
      // Identity-form mismatch is the silent-killer shape: the fetch was
      // opened to one spelling of the announcer and the wire presents
      // another — every slice drops here with zero other evidence.
      log.warn('UPDATE: slice dropped — sender mismatch', {
        transfer: bound.slice(0, 8), seq: slice.sequenceNumber,
        expected: String(st.fromNodeId).slice(-12), got: String(from || '').slice(-12),
      });
      return;
    }

    if (!st.slices.has(slice.sequenceNumber)) {
      st.slices.set(slice.sequenceNumber, slice);
      if (st.slices.size === 1) {
        log.info('UPDATE: first slice arrived', {
          transfer: bound.slice(0, 8), total: st.totalSlices ?? '?',
        });
      } else if (st.slices.size % 32 === 0) {
        log.info('UPDATE: transfer progress', {
          transfer: bound.slice(0, 8), have: st.slices.size, total: st.totalSlices ?? '?',
        });
      }
      if (st.totalSlices !== null && st.slices.size === st.totalSlices) {
        this._complete(bound);
        return;
      }
    }
    // Every arrival re-arms the repair quiet window — holes are only
    // requested once the flood has had its chance to land.
    this._armRepair(bound);
  }

  _handle(type, msg, from) {
    if (!msg || typeof msg !== 'object') return;

    if (type === UPDATE_MSG.FETCH) {
      if (!msg.transferId || !msg.packageHash) return;
      this._serve(msg.transferId, from, msg.packageHash).catch((err) => {
        log.warn('UPDATE: serve failed', { error: err.message });
      });
      return;
    }

    if (type === UPDATE_MSG.ERROR) {
      const st = this._pendingFetches.get(msg.transferId);
      if (st && from === st.fromNodeId) {
        this._fail(msg.transferId, msg.error || 'remote error');
      }
    }
  }
}

export default UpdateTransfer;
