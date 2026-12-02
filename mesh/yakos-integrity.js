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
 * "The standard is binary. The reality is ternary. The resonance is 432."
 */
/**
 * YakOS Integrity Bridge — the mesh-visible surface of the host's
 * verification mesh, for hosts that HAVE one.
 *
 * YakOS machines run a root-level sealing authority (yakos-verify-seal):
 * watched binaries and configs carry PQ signatures in xattrs, file
 * actions declare dirty-marks instead of signing, and a verdict file
 * summarizes the last pass. This module is the mesh's window into that
 * surface — and a deliberate no-op everywhere else.
 *
 * CAPABILITY-TIER PHILOSOPHY (mirrors capability-bands):
 *   A yakmesh node on Windows or a generic Linux box has no sealing
 *   authority underneath it — it cannot PROVE its binaries match what
 *   the operator intended, it can only assert. That is not a crime and
 *   never a penalty: the capability is simply UNDECLARED, the same way
 *   an unreachable pq-bridge leaves the mkc band undeclared. Degraded,
 *   legible, never punished. What this module never does is fabricate
 *   the capability on hosts that lack it.
 *
 * DIALECT NOTE: this file ships in the canonical tree on EVERY platform
 * — the network fingerprint forbids per-platform code differences, so
 * the tier distinction lives entirely in runtime activation, never in
 * which code is present.
 *
 * Two directions:
 *   read  — integrityHint() for echo:result metadata: signed, witnessed,
 *           peer-holdable statements about current binary reality.
 *   write — requestSealScan(): peer events (connects, wire transitions)
 *           declare a scan by touching the request channel. The mesh
 *           never signs or seals anything itself — it DECLARES, exactly
 *           like every other file action in the responsibility-inversion
 *           architecture. The root authority acts.
 *
 * @module mesh/yakos-integrity
 * @license YakMesh-NE-1.0 (YAKMESH NETWORK ENGINE LICENSE AGREEMENT v1.0)
 * @copyright 2026 YAKMESH™ Contributors
 */

import fs from 'node:fs';
import { createLogger } from '../utils/logger.js';

const log = createLogger('mesh:yakos-integrity');

const VERDICT_PATH = '/run/yakos/verify-verdict.json';
const REQUEST_PATH = '/run/yakos/request.d/seal-request';

/** Verdict freshness horizon — the periodic sweep runs every 30min;
 *  beyond 45min the verdict is stale evidence: the host may have the
 *  capability but the authority is not currently cycling. */
export const VERDICT_FRESH_MS = 45 * 60 * 1000;

/** Scan-request debounce — a peer-connect storm must not translate into
 *  a pass storm. The pass itself coalesces; this keeps the channel clean. */
const SCAN_DEBOUNCE_MS = 60_000;

let _lastScanAt = 0;
let _verdictCache = { at: 0, value: null };
const VERDICT_CACHE_TTL_MS = 5_000;

/**
 * Is this host YakOS-integrated? Presence of the verdict file is the
 * detection — the sealing authority creates it on the first pass and
 * nothing else ever does. Foreign hosts answer false and every other
 * function in this module becomes a no-op by contract.
 */
export function isIntegrated() {
  try {
    return fs.statSync(VERDICT_PATH).isFile();
  } catch {
    return false;
  }
}

/**
 * Read the current verdict, or null. Cached briefly — echo responses
 * can be frequent and the file changes at most once per pass. Failures
 * (mid-write reads, permissions) degrade to null, never throw: a bad
 * verdict read must never break mesh participation.
 */
export function readVerdict() {
  const now = Date.now();
  if (now - _verdictCache.at < VERDICT_CACHE_TTL_MS) return _verdictCache.value;
  let v = null;
  try {
    const parsed = JSON.parse(fs.readFileSync(VERDICT_PATH, 'utf8'));
    if (parsed && typeof parsed === 'object' && typeof parsed.state === 'string') {
      v = parsed;
    }
  } catch { /* absent or mid-write — both are simply "no verdict yet" */ }
  _verdictCache = { at: now, value: v };
  return v;
}

/** A verdict is evidence only while the authority is demonstrably cycling. */
export function verdictFresh(v) {
  return !!(v && Number.isFinite(v.passAt) && (Date.now() - v.passAt) < VERDICT_FRESH_MS);
}

/**
 * The echo:result hint — compact, bounded, signable. Returns null when
 * the capability is absent (foreign host) or the verdict is unreadable;
 * the field is then simply absent from responses, undeclared. The state
 * 'unknown-stale' is reported honestly when the verdict exists but the
 * authority has stopped cycling — presence without freshness is its own
 * signal and must not read as clean.
 */
export function integrityHint() {
  if (!isIntegrated()) return null;
  const v = readVerdict();
  if (!v) return null;
  const fresh = verdictFresh(v);
  return {
    state: fresh ? v.state : 'unknown-stale',
    // 32 hex chars (128 bits) — collision-proof for the hold-to-account
    // use, half the wire cost of the full digest.
    vh: typeof v.verdictHash === 'string' ? v.verdictHash.slice(0, 32) : null,
    passAt: v.passAt ?? null,
    w: v.watched ?? null,
  };
}

/**
 * Declare a verification scan — the write direction. Touches the
 * request channel the systemd path unit watches; the root pass consumes
 * it. Debounced internally so callers can fire freely on every peer
 * event without thinking. No-op on foreign hosts; errors never escape —
 * a scan request is a hardening nicety, never worth a mesh failure.
 *
 * @returns {boolean} true when a request was actually placed
 */
export function requestSealScan() {
  if (!isIntegrated()) return false;
  const now = Date.now();
  if (now - _lastScanAt < SCAN_DEBOUNCE_MS) return false;
  try {
    fs.closeSync(fs.openSync(REQUEST_PATH, 'a'));
    _lastScanAt = now;
    log.info('seal scan declared — peer event triggered verification pass');
    return true;
  } catch {
    return false; // no write permission, no channel — either way, not ours to fix
  }
}

/**
 * Is the host currently reporting compromised? The immune-response input:
 * tamper/rollback are positive detections; unknown-stale is NOT — a dead
 * authority is degraded, not convicted.
 */
export function hostCompromised() {
  if (!isIntegrated()) return false;
  const v = readVerdict();
  if (!v || !verdictFresh(v)) return false;
  return v.state === 'tamper' || v.state === 'rollback';
}
