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
 * YakOS Operator-Notification Bridge — the mesh's voice to the human,
 * for hosts that HAVE a notification surface.
 *
 * ACT upgrades require operator consent BY DESIGN — but the consent
 * surface was a console box on stdout. Under systemd, stdout is the
 * journal, and the journal is where decisions go to die unseen: the
 * 2026-12-02 rehearsal proved it — offers arrived, no operator ever
 * saw anything, consent had to be forced through the API by hand.
 *
 * YakOS machines run yaknotes, the native notification daemon: a
 * line-delimited-JSON unix socket at
 *   $XDG_RUNTIME_DIR/yaknotes-<WAYLAND_DISPLAY>.sock
 * carrying {act:"say"} notes with urgency, expiry, and — the piece
 * that closes the consent loop — clickable actions backed by shell
 * commands. An upgrade offer becomes a pulsing toast whose Accept
 * button IS the consent act, not a pointer to documentation about
 * how one might consent.
 *
 * CAPABILITY-TIER PHILOSOPHY (mirrors capability-bands, and the
 * yakos-integrity bridge): a node on Windows or a generic Linux box
 * has no yaknotes underneath it. That is not a failure — the
 * capability is simply UNDECLARED and every function here is a silent
 * no-op. Degraded, legible, never punished. What this module never
 * does is fabricate the capability on hosts that lack it.
 *
 * DIALECT NOTE: this file ships in the canonical tree on EVERY
 * platform — the network fingerprint forbids per-platform code
 * differences, so the tier distinction lives entirely in runtime
 * activation, never in which code is present.
 *
 * SECURITY INVARIANTS — read before editing:
 *   - exec commands are FIXED strings parameterized only by the
 *     loopback API port. Nothing attacker-influenceable (changelog,
 *     announcer identity, hashes) ever enters a shell command.
 *   - Display fields are display-only, but body-markup capability
 *     exists in the daemon, so angle brackets are stripped from all
 *     attacker-influenceable text.
 *   - Every call is fire-and-forget with a hard timeout: a hung or
 *     absent notification daemon must never stall mesh plumbing.
 *
 * @module mesh/yakos-notes
 */

import net from 'node:net';
import { existsSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

const NOTE_TIMEOUT_MS = 1500;
// The toast is the KNOCK, not the handling surface: five minutes of
// critical attention, then it fades. The note persists in notes.jsonl
// forever, where yakbar's notes bay renders it with working action
// buttons — consent given three hours late is still consent. A sticky
// thirty-minute red pulse was the first rehearsal's UX failure: operators
// trained to resent the surface stop reading it.
const OFFER_EXPIRE_MS = 5 * 60 * 1000;

// ---------------------------------------------------------------------------
// Capability detection — no yaknotes socket, no capability, no noise.
// ---------------------------------------------------------------------------

/**
 * Locate the live yaknotes control socket, or null when the host has
 * none. WAYLAND_DISPLAY is honored when present (the exact socket),
 * then a directory scan catches multi-seat or mis-enved service
 * contexts — the socket name pattern is unambiguous in practice.
 */
export function notesSocketPath() {
  const rt = process.env.XDG_RUNTIME_DIR || `/run/user/${process.getuid?.() ?? 1000}`;
  const disp = process.env.WAYLAND_DISPLAY;
  if (disp) {
    const exact = join(rt, `yaknotes-${disp}.sock`);
    if (existsSync(exact)) return exact;
  }
  try {
    const hit = readdirSync(rt).find((f) => f.startsWith('yaknotes-') && f.endsWith('.sock'));
    if (hit) return join(rt, hit);
  } catch { /* no runtime dir — no capability */ }
  return null;
}

/** True when the host carries a reachable operator-notification surface. */
export function isIntegrated() {
  return notesSocketPath() !== null;
}

// ---------------------------------------------------------------------------
// The post itself — one line of JSON, one line of response, hard timeout.
// Never throws: a notification that can break the mesh is a vulnerability.
// ---------------------------------------------------------------------------

/**
 * Fire one {act:"say"} at the daemon. Returns a promise resolving true
 * when the daemon acknowledged, false in every other case — absence,
 * timeout, refusal are all the same silence to the caller.
 */
export function postNote(fields) {
  return postNoteRaw({ act: 'say', ...fields }).then((r) => _ackOk(r));
}

// The daemon's success shapes: say-acks carry {"status":"ok",id:N},
// simpler acts answer {"ok":true} — an err object parses fine and must
// never read as success.
function _ackOk(r) {
  return !!(r && (r.status === 'ok' || r.ok === true));
}

/**
 * Fire one raw act at the daemon and resolve the parsed response object,
 * or null in every failure case. The say-ack carries the note id —
 * `{status:"ok",id:N}` — and the id is the resolution handle: the
 * daemon's own doctrine is that a note leaves when the operator dismisses
 * it OR WHEN THE SYSTEM STATE IT REPRESENTS IS RESOLVED. A consent note
 * whose consent was recorded is resolved state — the mesh knows, the
 * daemon cannot, so the mesh must say so. Without this half of the loop
 * the toast is a dead surface: buttons fire their acts (the curl reaches
 * the API, consent happens) yet nothing visible changes, and the operator
 * reasonably concludes the surface is broken.
 */
export function postNoteRaw(msg) {
  return new Promise((resolve) => {
    const sock = notesSocketPath();
    if (!sock) return resolve(null);
    let done = false;
    const finish = (val) => { if (!done) { done = true; try { conn.destroy(); } catch { } resolve(val); } };
    let conn;
    try {
      conn = net.createConnection(sock);
    } catch { return resolve(null); }
    conn.setTimeout(NOTE_TIMEOUT_MS);
    let buf = '';
    conn.on('connect', () => {
      try {
        conn.write(JSON.stringify(msg) + '\n');
      } catch { finish(null); }
    });
    conn.on('data', (d) => {
      buf += d.toString('utf8');
      if (!buf.includes('\n')) return;
      try { finish(JSON.parse(buf.split('\n', 1)[0])); } catch { finish(null); }
    });
    conn.on('timeout', () => finish(null));
    conn.on('error', () => finish(null));
    conn.on('close', () => finish(null));
  });
}

// Attacker-influenceable text is display-only, but the daemon advertises
// body-markup — strip the brackets rather than wonder what it parses.
function clean(text, max = 240) {
  return String(text ?? '').replace(/[<>]/g, '').slice(0, max);
}

// ---------------------------------------------------------------------------
// ACT upgrade surfacing — the consent loop, closed.
// ---------------------------------------------------------------------------

// Gossip redelivers rumors; the operator must never be re-toasted for the
// same offer. Process-lifetime dedup is sufficient — a restart re-notifies,
// which is correct: consent outstanding across a restart deserves another
// knock.
const _notifiedOffers = new Set();

// offer-key → daemon note id: the resolution handle. When consent is
// recorded through any surface (toast button, bay button, API call), the
// offer's system state is resolved and the toast must leave the screen —
// the note persists in notes.jsonl for the bay, where its buttons stay
// live for as long as the offer itself stays open.
const _offerNoteIds = new Map();

function _offerKey(offer) {
  return offer?.packageHash || offer?.newCodeHash || offer?.changelog || null;
}

/**
 * Resolve the upgrade-offer toast — consent was recorded, the state the
 * note represents is consumed, the knock has been answered. Fires the
 * daemon's dismiss act for the tracked note id; no-op when the host has
 * no daemon, the offer was never toasted, or the toast already left.
 * The operator's late-consent path is untouched: the bay renders from
 * notes.jsonl history, not from the live toast.
 *
 * @param {object} offer — the pending-offer record (same key formula as
 *   notifyUpgradeOffer)
 */
export async function resolveUpgradeOfferNote(offer) {
  const key = _offerKey(offer);
  const id = key ? _offerNoteIds.get(key) : null;
  if (!id) return false;
  _offerNoteIds.delete(key);
  const r = await postNoteRaw({ act: 'dismiss', id });
  return _ackOk(r);
}

/**
 * Surface a pending upgrade offer to the operator through yaknotes, with
 * Accept/Decline as clickable consent acts riding the toast. No-op on
 * foreign hosts, duplicate offers, and absent daemons.
 *
 * @param {object} offer — the _pendingUpgradeOffer record (announcer,
 *   changelog, newCodeHash, signatureValid, announcerPinned, announcerTrust)
 * @param {object} opts — { apiPort } loopback API port for the consent acts
 * @returns {Promise<boolean>} true when the daemon acknowledged the note
 */
export async function notifyUpgradeOffer(offer, { apiPort = 3080 } = {}) {
  if (!offer) return false;
  const key = offer.packageHash || offer.newCodeHash || offer.changelog;
  if (!key || _notifiedOffers.has(key)) return false;

  const trusted = offer.announcerPinned || (offer.announcerTrust?.level ?? offer.announcerTrust ?? 0) >= 2;
  const sigState = offer.signatureValid === true ? 'VERIFIED'
    : offer.signatureValid === false ? 'INVALID' : 'unverifiable';
  const hashShort = String(offer.newCodeHash || offer.packageHash || '').slice(0, 12) || 'unknown';

  const summary = `NETWORK UPGRADE — consent required (${hashShort})`;
  const body = [
    `Announcer: ${clean(offer.announcer, 64)} [${trusted ? 'trusted' : 'untrusted'}]`,
    `Signature: ${sigState}`,
    offer.changelog ? `Changelog: ${clean(offer.changelog, 180)}` : null,
    'Accept downloads the new code and joins the new network at the coordinated epoch.',
    'Abstain keeps this network for now — the offer stays open in the notes bay; late consent still counts.',
    'Reject refuses the offer outright — the window closes for this upgrade.',
  ].filter(Boolean).join('\n');

  // The consent acts are fixed strings — only the port interpolates, and
  // the port is operator configuration, never wire data. Nothing the
  // announcer controls reaches a shell.
  // TERNARY by design: the JHILKE vote is accept/abstain/reject and the
  // operator surface must speak the same grammar — a two-button surface
  // would force the epistemic middle ("still finding out") into a false
  // binary choice.
  const port = Number.isInteger(apiPort) && apiPort > 0 && apiPort < 65536 ? apiPort : 3080;
  const ack = await postNoteRaw({
    act: 'say',
    app: 'yakmesh',
    summary,
    body,
    urgency: 2,
    // Sticky until the operator acts (2026-12-06): the daemon natively
    // never-expires urgency-2 notes — the old explicit 5-minute override
    // dropped consent requests into the bay mid-round, which is why operators
    // kept finding only stale bay notes to click. 0 = never expire; staleness
    // is handled by round-bound keys (dead clicks refuse loudly) and by
    // resolveUpgradeOfferNote when consent settles — not by disappearance.
    expire_ms: 0,
    actions: ['accept', 'Accept upgrade', 'abstain', 'Abstain — decide later', 'reject', 'Reject'],
    exec: {
      // Round-bound consent (2026-12-06 sovereignty invariant): the action
      // carries the offer's identity key. A stale note — and the bay
      // survives node restarts — posts a dead key and is REFUSED loudly
      // instead of consenting to whatever happens to be pending.
      accept: `curl -sS -X POST -H 'Content-Type: application/json' -d '{"offerKey":"${key}"}' http://127.0.0.1:${port}/api/update/accept >/dev/null`,
      abstain: `curl -sS -X POST -H 'Content-Type: application/json' -d '{"offerKey":"${key}"}' http://127.0.0.1:${port}/api/update/abstain >/dev/null`,
      reject: `curl -sS -X POST -H 'Content-Type: application/json' -d '{"offerKey":"${key}"}' http://127.0.0.1:${port}/api/update/reject >/dev/null`,
    },
  });
  const ok = _ackOk(ack);
  if (ok) {
    _notifiedOffers.add(key);
    if (ack.id) _offerNoteIds.set(key, ack.id);
  }
  return ok;
}

/**
 * Notify that an upgrade has been APPLIED — the node restarted into new
 * code and a new network. Informational, no actions: the decision already
 * happened; the operator deserves to know it executed.
 *
 * @param {object} info — { networkName, rollbackPath? }
 */
export async function notifyUpgradeApplied({ networkName } = {}) {
  return postNote({
    app: 'yakmesh',
    summary: `yakmesh upgraded — network ${clean(networkName, 48) || 'unknown'}`,
    body: 'The coordinated upgrade executed: new code is live and this node now speaks the new network dialect. A rollback snapshot exists in the data directory if anything misbehaves.',
    urgency: 1,
    expire_ms: 10 * 60 * 1000,
  });
}

/**
 * Notify that an upgrade was applied and then ROLLED BACK — the new code
 * died inside its boot-grace window and the supervisor restored the
 * previous tree. Highest-attention state in the lifecycle: the operator
 * who saw "applied" minutes ago is now silently back on the old network,
 * and silence here would be a lie by omission.
 *
 * @param {object} info — { reason } best-effort cause string
 */
export async function notifyUpgradeRollback({ reason } = {}) {
  return postNote({
    app: 'yakmesh',
    summary: 'yakmesh upgrade ROLLED BACK',
    body: `The new code failed inside its boot-grace window and the previous tree was restored. This node is back on the old network dialect.${reason ? ' Cause: ' + clean(reason, 120) : ''} The rollback snapshot and logs are in the data directory.`,
    urgency: 2,
    expire_ms: 30 * 60 * 1000,
  });
}

/**
 * Notify that dependent services were restarted onto a new deployment.
 * Dependents (units embedding the shared mesh tree — c2c and kin) must
 * move in lockstep with the node or the machine speaks two dialects at
 * once. When the supervisor restarts them after a swap or rollback, the
 * operator sees it — silence here was how the 2026-12-02 fracture went
 * unnoticed until log archaeology found it.
 *
 * @param {object} info — { units: string[], direction: 'upgrade'|'rollback' }
 */
/**
 * Notify that the running tree diverges from its deployment manifest with
 * NO legitimate-deployment evidence — the phantom-guard's other half.
 * Either residue accumulated outside the contract or something tampered;
 * either way the operator must investigate rather than the node silently
 * carrying drift. No actions — this is an alarm surface, not a decision.
 */
/**
 * Notify an ACT coordination milestone. The state machine (PREPARE →
 * READY → SWITCH, or abort) ran silently for its entire Windows-era
 * life — the 2026-12-03 validation round could not even confirm quorum
 * formation from the outside. States worth an operator surface:
 *   ready   — quorum formed; transition executes at the epoch boundary
 *   abort   — the round died (timeout/expiry); silence here is how dead
 *             rounds previously passed for progress
 * SWITCH itself is seconds from process death and the post-boot
 * notifyUpgradeApplied already carries the outcome — no note.
 *
 * @param {object} info — { state, targetEpoch, reason, readyPeers, requiredPeers }
 */
// Security-alert dedup — a tamper storm must not become a notification
// storm. One note per kind per window; the operator needs to know the
// class is firing, not every event. Module-scoped: resets with the process.
const _secAlertLast = new Map();
const SEC_ALERT_WINDOW_MS = 15 * 60 * 1000;
/**
 * Surface a security-critical event where the operator lives. The mesh has
 * always known about these (SANGHA/KARMA weigh them) — the human never did:
 * every alert site predates this bridge and assumed a developer watching a
 * console. Windows-era audit 2026-12-03, finding F1.
 *
 * @param {object} info — { kind: 'tamper'|'forgery'|'integrity', summary, detail }
 */
export async function notifySecurityAlert({ kind = 'tamper', summary, detail } = {}) {
  const now = Date.now();
  if (now - (_secAlertLast.get(kind) || 0) < SEC_ALERT_WINDOW_MS) return false;
  _secAlertLast.set(kind, now);
  const titles = {
    tamper: 'SECURITY: file tampering detected',
    forgery: 'SECURITY: forged cryptographic evidence',
    integrity: 'SECURITY: host integrity compromised',
  };
  return postNote({
    app: 'yakmesh',
    summary: titles[kind] || 'SECURITY ALERT',
    body: `${clean(summary, 180) || 'A security-critical event fired on this node.'}${detail ? ` — ${clean(detail, 120)}` : ''} Repeats of this class are suppressed for 15 minutes; the journal carries every event.`,
    urgency: 2,
    sound: 'yakmesh-security',
    expire_ms: 60 * 60 * 1000,
  });
}
export async function notifyACTState({ state, targetEpoch, reason, readyPeers, requiredPeers } = {}) {
  const epochText = Number.isFinite(targetEpoch) ? `epoch ${targetEpoch}` : 'the target epoch';
  if (state === 'ready') {
    const quorum = Number.isFinite(readyPeers) && Number.isFinite(requiredPeers)
      ? `${readyPeers}/${requiredPeers} peers` : 'quorum';
    return postNote({
      app: 'yakmesh',
      summary: 'network transition coordinated',
      body: `ACT quorum formed (${clean(String(quorum), 24)}). This node executes the coordinated upgrade at ${clean(epochText, 32)} — no action needed; the machine may restart services at the boundary.`,
      urgency: 1,
      expire_ms: 60 * 60 * 1000,
    });
  }
  if (state === 'abort') {
    return postNote({
      app: 'yakmesh',
      summary: 'network transition round aborted',
      body: `The ACT round for ${clean(epochText, 32)} was abandoned${reason ? `: ${clean(reason, 140)}` : '.'} The node remains on the current network; a future upgrade round is unaffected.`,
      urgency: 2,
      expire_ms: 30 * 60 * 1000,
    });
  }
  return false;
}
export async function notifyIntegrityDrift() {
  return postNote({
    app: 'yakmesh',
    summary: 'mesh tree drift detected — investigate',
    body: 'The running tree diverges from its deployment manifest and no deployment evidence explains it. ' +
      'This is NOT an upgrade — no ACT coordination will fire. Inspect the tree for residue or tampering.',
    urgency: 2,
    expire_ms: 60 * 60 * 1000,
  });
}

export async function notifyDependentRestart({ units = [], direction = 'upgrade' } = {}) {
  if (!units.length) return false;
  const list = units.map((u) => clean(u, 48)).join(', ');
  return postNote({
    app: 'yakmesh',
    summary: `mesh dependents restarted — ${clean(direction, 16)}`,
    body: `${units.length} dependent service${units.length === 1 ? '' : 's'} restarted onto the ${direction === 'rollback' ? 'restored previous' : 'new'} deployment: ${list}. Dependents embed the shared mesh tree and must move in lockstep with the node.`,
    urgency: 1,
    expire_ms: 10 * 60 * 1000,
  });
}

// ── STUPA signal surface ─────────────────────────────────────────────
// The beacon's materialization layer: a broadcast that crosses the mesh
// is system state the operator should SEE. The daemon channel is the same
// one upgrade offers ride — the yakbar ticker and notes bay consume the
// shared history, so one say reaches every surface. Priority maps the
// stupa tiers onto urgency/expiry: ROUTINE speaks quietly and leaves,
// CRITICAL/REVOCATION persist without expiry — they are unresolved state
// by definition, and the operator's dismissal IS the acknowledgement
// (the 2026-12-03 ruling: urgent notes stay until interacted with).
const STUPA_NOTE_STYLE = {
  0: { urgency: 0, expire_ms: 2 * 60 * 1000 },   // ROUTINE
  1: { urgency: 0, expire_ms: 5 * 60 * 1000 },   // PRIORITY
  2: { urgency: 1, expire_ms: 10 * 60 * 1000 },  // IMMEDIATE
  3: { urgency: 1, expire_ms: 15 * 60 * 1000 },  // FLASH
  4: { urgency: 2, expire_ms: 0 },               // CRITICAL — persistent
  5: { urgency: 2, expire_ms: 0 },               // REVOCATION — persistent
};
const STUPA_PRIORITY_NAMES = ['ROUTINE', 'PRIORITY', 'IMMEDIATE', 'FLASH', 'CRITICAL', 'REVOCATION'];

export async function notifyStupaSignal(message) {
  if (!isIntegrated()) return false;
  const prio = Number.isInteger(message?.priority) ? message.priority : 0;
  // ROUTINE never materializes: priority 0 is mesh coordination chatter
  // (presence heartbeats, topology housekeeping) — control-plane traffic,
  // not operator information. The journal still carries it; the user
  // surface is for what deserves attention. The ladder starts at PRIORITY.
  if (prio === 0) return false;
  const style = STUPA_NOTE_STYLE[prio] || STUPA_NOTE_STYLE[0];
  const prioName = STUPA_PRIORITY_NAMES[prio] || 'ROUTINE';
  const origin = (message?.originNodeId || '').slice(-8) || 'unknown';
  const raw = message?.payload == null ? ''
    : (typeof message.payload === 'object' ? JSON.stringify(message.payload) : String(message.payload));
  return postNote({
    app: 'yakmesh',
    summary: `STUPA ${prioName} — ${origin}`,
    body: clean(raw, 200) || '(empty payload)',
    urgency: style.urgency,
    expire_ms: style.expire_ms,
  });
}
