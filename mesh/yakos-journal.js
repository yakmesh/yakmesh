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
 * YakOS System Journal Bridge — the mesh reports to the OS subconscious.
 *
 * yaknotes is the operator surface (the knock); the verifyd journal is the
 * machine's own memory — session-scoped, machine-readable, semantically
 * searchable through yakforge. Security-critical mesh verdicts (karma
 * transitions, chirp evidence, DOKO gates, ANNEX drops, ACT transitions,
 * transfer failures) belong in BOTH: the operator needs the toast, the OS
 * needs the record. Before this bridge the verdict chain existed nowhere
 * except stdout — undebbuggable after the fact, invisible to verifyd.
 *
 * Contract (yakos-verifyd :9989, loopback-only):
 *   POST /journal  {"kind": "fail"|"note"|..., "text": "..."}
 * The journal JSONL+markdown twin lands in ~/.local/share/yakos/sessions/.
 *
 * Cross-platform abstention: hosts without verifyd (Windows, macOS,
 * standalone Linux) probe once as absent and every write is a silent no-op —
 * same capability philosophy as yakos-notes. Presence is re-probed on a slow
 * cadence so a verifyd that starts after us is picked up.
 *
 * Never throws. Never blocks the event loop for more than the POST itself.
 * A journal write that can break the mesh is a vulnerability.
 *
 * @module mesh/yakos-journal
 * @version 1.0.0
 */

import { createLogger } from '../utils/logger.js';

const log = createLogger('mesh:yakos-journal');

const VERIFYD_PORT = process.env.YAKOS_VERIFYD_PORT || 9989;
const JOURNAL_URL = `http://127.0.0.1:${VERIFYD_PORT}/journal`;
const HEALTH_URL = `http://127.0.0.1:${VERIFYD_PORT}/health`;
const PROBE_TIMEOUT_MS = 1200;
const POST_TIMEOUT_MS = 1500;
// Re-probe absence every 5 minutes — a verifyd that comes up later
// (boot ordering, repairs) must be discovered without a node restart.
const REPROBE_MS = 5 * 60 * 1000;

let _available = null;      // null = unprobed, true/false = verdict
let _lastProbe = 0;

/**
 * Probe verifyd reachability. Cached; absence re-probed on cadence,
 * presence trusted until a write fails (then re-probed).
 */
async function probe() {
  const now = Date.now();
  if (_available === true && now - _lastProbe < REPROBE_MS) return true;
  if (_available === false && now - _lastProbe < REPROBE_MS) return false;
  _lastProbe = now;
  try {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), PROBE_TIMEOUT_MS);
    const res = await fetch(HEALTH_URL, { signal: ctrl.signal });
    clearTimeout(t);
    _available = res.ok;
  } catch {
    _available = false;
  }
  return _available;
}

/**
 * Append one event to the OS subconscious. Fire-and-forget — the promise
 * resolves true/false but callers are expected to ignore it. Never throws.
 *
 * Kind mapping follows the journal's existing vocabulary: security-relevant
 * failures are 'fail' (they count in the OS's own failure counters — a mesh
 * security failure IS an OS failure), state transitions and evidence are
 * 'note'. Text always carries the 'yakmesh' prefix for attribution and
 * journalRecall substring scans.
 *
 * @param {string} kind - 'fail' | 'note' (journal vocabulary)
 * @param {string} text - single-line event detail (newlines stripped)
 * @returns {Promise<boolean>} true when the journal acknowledged
 */
export async function jevent(kind, text) {
  try {
    if (!(await probe())) return false;
    const clean = String(text).replace(/[\r\n]+/g, ' ').slice(0, 480);
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), POST_TIMEOUT_MS);
    const res = await fetch(JOURNAL_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ kind, text: clean }),
      signal: ctrl.signal,
    });
    clearTimeout(t);
    if (!res.ok) {
      _available = null; // force re-probe next time — verifyd may have restarted
      return false;
    }
    return true;
  } catch {
    _available = null;
    return false;
  }
}

/** True when the host carries a reachable yakos system journal. */
export async function journalIntegrated() {
  return probe();
}

// ---------------------------------------------------------------------------
// Event-family helpers — one line at the call site, consistent attribution.
// ---------------------------------------------------------------------------

/** KARMA trust transition — the verdict plus its evidence chain. */
export function jKarma({ nodeId, from, to, reason, detail }) {
  const dir = to > from ? 'promoted' : 'demoted';
  const kind = to === 0 ? 'fail' : 'note';
  return jevent(kind,
    `yakmesh karma: ${shortId(nodeId)} ${dir} ${from}→${to} — ${reason}${detail ? ` [${detail}]` : ''}`);
}

/** JHILKE chirp evidence — failures AND healing, with the numbers. */
export function jChirp({ nodeId, consecutiveFailures, healed = false, detail }) {
  if (healed) {
    return jevent('note', `yakmesh chirp: ${shortId(nodeId)} verification restored${detail ? ` [${detail}]` : ''}`);
  }
  return jevent('fail',
    `yakmesh chirp: ${shortId(nodeId)} verification failed (consecutive=${consecutiveFailures})${detail ? ` [${detail}]` : ''}`);
}

/** ANNEX channel events — the previously-silent drop surfaces. */
export function jAnnex(what, detail) {
  return jevent('fail', `yakmesh annex: ${what}${detail ? ` [${detail}]` : ''}`);
}

/** Update-transfer events — serve/fetch/fail with transfer detail. */
export function jUpdate(what, detail) {
  const kind = /fail|error|stall|timeout/i.test(what) ? 'fail' : 'note';
  return jevent(kind, `yakmesh update: ${what}${detail ? ` [${detail}]` : ''}`);
}

/** ACT state transitions. */
export function jACT(what, detail) {
  return jevent('note', `yakmesh act: ${what}${detail ? ` [${detail}]` : ''}`);
}

/** Security alerts — mirrors the yaknotes security path into the journal. */
export function jSecurity(kind_, summary, detail) {
  return jevent('fail', `yakmesh security/${kind_}: ${summary}${detail ? ` [${detail}]` : ''}`);
}

function shortId(id) {
  const s = String(id ?? 'unknown');
  // nodeIds end in -pq-XXXX which is the operator-facing tag; persistentIds
  // are long yak-ternary — either way the tail is the distinguishing part.
  return s.length <= 24 ? s : `…${s.slice(-20)}`;
}

// ---------------------------------------------------------------------------
// Throttle — high-frequency drop paths (ANNEX envelopes, decrypt failures)
// can fire per-message during a mismatch storm. The OS subconscious needs
// the signal, not 1,800 copies of it: identical signatures collapse into
// one event per window, with a suppression count appended when they recur.
// ---------------------------------------------------------------------------
const THROTTLE_WINDOW_MS = 60000;
const _throttle = new Map(); // signature -> { last, suppressed }

export async function jeventThrottled(signature, kind, textFn) {
  const now = Date.now();
  const e = _throttle.get(signature);
  if (e && now - e.last < THROTTLE_WINDOW_MS) {
    e.suppressed++;
    return false;
  }
  const suppressed = e?.suppressed ?? 0;
  _throttle.set(signature, { last: now, suppressed: 0 });
  const text = typeof textFn === 'function' ? textFn(suppressed) : textFn;
  return jevent(kind, suppressed > 0 ? `${text} (+${suppressed} suppressed)` : text);
}

/** ANNEX channel events — the previously-silent drop surfaces. Throttled. */
export function jAnnexDrop(what, detail) {
  return jeventThrottled(`annex:${what}`, 'fail',
    (sup) => `yakmesh annex: ${what}${detail ? ` [${detail}]` : ''}`);
}

export default {
  jevent, journalIntegrated, jKarma, jChirp, jAnnex, jUpdate, jACT, jSecurity,
};
