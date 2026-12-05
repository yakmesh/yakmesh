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
 * Yakmesh BATTO — sealed proof of network transition
 * 
 * ═══════════════════════════════════════════════════════════════════════════════
 * THE TRAIL: "WE WENT HERE, AT THIS EPOCH, WITH THIS BUILD"
 * ═══════════════════════════════════════════════════════════════════════════════
 * 
 * When a network transitions to a new codebase fingerprint, peers that missed
 * the window — offline, abstaining, on vacation — lose gossip contact entirely:
 * the fingerprint wall is silent by design. The trail artifact is the portable,
 * verifiable object that carries the transition record OUTSIDE the fingerprint
 * boundary: which network the cohort became, which build it runs, at which
 * epoch it moved — sealed so a stranger cannot forge a trail and a returning
 * peer cannot be misdirected.
 * 
 * CONSTRUCTION (ratified 2026-12-04):
 *   payload  — canonical fixed-key JSON (what the Hourglass signature covers)
 *   seal     — Hourglass signature (AVOTH) + signer's epoch commitment set
 *   integrity— YPC-27 checksum over the whole envelope, PROTOCOL_DOMAIN.BATTO
 * 
 * PROPERTIES THAT FALL OUT OF THE PRIMITIVES:
 *   - Hourglass signs exactly once per epoch (409 on reuse): a seal in epoch E
 *     is unforgeable proof of WHEN it was made.
 *   - Old-epoch signatures verify via archived commitments (sig.epoch lookup):
 *     the artifact survives the signer flipping forward — a returning peer can
 *     verify a seal made before it ever woke up.
 *   - Foreign glasses are uniquely seeded, so sigCommitments MUST ride inside
 *     the envelope — they are part of the format, not metadata.
 * 
 * TWO EPOCH SPACES — do not confuse them:
 *   payload.epoch  — CANONICAL phase epoch of the transition (semantic: when
 *                    the network moved; the same space ACT execution targets)
 *   sig.epoch      — AVOTH hourglass epoch internal to the signature (the
 *                    archive lookup key; the 30-second attestation space)
 * 
 * VALIDATION IS NAMCHE-STYLE: binary pass/fail, no partial credit. Unknown
 * keys invalidate the artifact — anything unsigned and unchecksummed is
 * malleability surface, and the mesh does not carry malleability.
 * 
 * Signing is dependency-injected: production passes avothBridge.hourglassSign
 * / hourglassVerify; tests pass fakes. The module itself never touches the
 * network, the bridge, or the filesystem.
 */

import { wrapWithChecksum, unwrapWithChecksum, PROTOCOL_DOMAIN } from '../oracle/packet-checksum.js';

/**
 * Payload keys in canonical order. Fixed forever once artifacts ship —
 * both sides derive the canonical string independently and byte-identically.
 */
export const BATTO_PAYLOAD_KEYS = Object.freeze([
  'networkName',   // where the cohort went (codebase-hash-derived name)
  'buildHash',     // what it runs — manifest/codebase hash (the build nonce)
  'generation',    // upgrade generation counter — artifacts chain by it
  'epoch',         // canonical phase epoch of the transition
  'direction',     // 'upgrade' | 'rollback'
  'landedAt',      // ISO timestamp of the landing
  'persistentId',  // signer continuity identity (survives code swaps)
  'nodeId',        // signer node id
]);

const ENVELOPE_KEYS = Object.freeze([
  ...BATTO_PAYLOAD_KEYS, 'signature', 'sigCommitments', 'ypc27',
]);

export const TRAIL_DIRECTIONS = Object.freeze(['upgrade', 'rollback']);

/**
 * Canonical string form of a trail payload — what the Hourglass signature
 * covers. Fixed key order; null-normalized; both sides derive identically.
 * Mirrors the upgrade-proposal canonicalization pattern.
 * @param {Object} fields
 * @returns {string}
 */
export function canonicalTrailPayload(fields) {
  const canon = {};
  for (const key of BATTO_PAYLOAD_KEYS) {
    canon[key] = fields[key] ?? null;
  }
  return JSON.stringify(canon);
}

/**
 * Structural validation — presence, types, exact key set. No cryptography;
 * cheap enough to run before any verify call, strict enough to reject
 * malleability. Returns { valid, reason? } — reason strings are stable
 * tokens, not prose, so callers can branch on them.
 */
export function validateTrailStructure(artifact) {
  if (!artifact || typeof artifact !== 'object' || Array.isArray(artifact)) {
    return { valid: false, reason: 'NOT_AN_OBJECT' };
  }
  const keys = Object.keys(artifact).sort();
  const expected = [...ENVELOPE_KEYS].sort();
  if (keys.length !== expected.length || keys.some((k, i) => k !== expected[i])) {
    return { valid: false, reason: 'KEY_SET_MISMATCH' };
  }
  if (typeof artifact.networkName !== 'string' || !artifact.networkName) {
    return { valid: false, reason: 'NETWORK_NAME_MISSING' };
  }
  if (typeof artifact.buildHash !== 'string' || !artifact.buildHash) {
    return { valid: false, reason: 'BUILD_HASH_MISSING' };
  }
  if (!Number.isInteger(artifact.generation) || artifact.generation < 0) {
    return { valid: false, reason: 'GENERATION_INVALID' };
  }
  if (!Number.isInteger(artifact.epoch) || artifact.epoch < 0) {
    return { valid: false, reason: 'EPOCH_INVALID' };
  }
  if (!TRAIL_DIRECTIONS.includes(artifact.direction)) {
    return { valid: false, reason: 'DIRECTION_INVALID' };
  }
  if (typeof artifact.landedAt !== 'string' || Number.isNaN(Date.parse(artifact.landedAt))) {
    return { valid: false, reason: 'LANDED_AT_INVALID' };
  }
  if (typeof artifact.persistentId !== 'string' || !artifact.persistentId) {
    return { valid: false, reason: 'PERSISTENT_ID_MISSING' };
  }
  if (typeof artifact.nodeId !== 'string' || !artifact.nodeId) {
    return { valid: false, reason: 'NODE_ID_MISSING' };
  }
  if (typeof artifact.signature !== 'string' || !artifact.signature) {
    return { valid: false, reason: 'SIGNATURE_MISSING' };
  }
  if (!artifact.sigCommitments || typeof artifact.sigCommitments !== 'object') {
    return { valid: false, reason: 'COMMITMENTS_MISSING' };
  }
  return { valid: true };
}

/**
 * Create a sealed trail artifact.
 * @param {Object} fields - the payload fields (see BATTO_PAYLOAD_KEYS)
 * @param {(message: string) => Promise<{signature: string, commitments: Object}>} sign
 *   injected Hourglass signer — production: avothBridge.hourglassSign
 * @returns {Promise<Object>} sealed artifact envelope with ypc27 integrity
 * @throws if the signer fails or omits signature/commitments — a trail that
 *   cannot prove itself must not exist at all (no silent degradation)
 */
export async function createTrailArtifact(fields, sign) {
  // Fail fast on field-type violations BEFORE signing: the module doctrine
  // is that a trail which cannot prove itself must not exist at all — and
  // a defect sealed under a valid signature is permanent, since repairing
  // the field would break the signature (measured live 2026-12-05: the
  // first two production artifacts sealed landedAt as a number against the
  // ISO-string contract — crypto-valid, structurally invalid forever).
  const structure = validateTrailStructure({
    ...canonicalTrailFields(fields),
    signature: 'x', sigCommitments: {}, ypc27: 'x',
  });
  if (!structure.valid) {
    throw new Error(`trail artifact: refusing to seal structurally invalid trail — ${structure.reason}`);
  }
  const canonical = canonicalTrailPayload(fields);
  const sig = await sign(canonical);
  if (!sig?.signature || !sig?.commitments) {
    throw new Error('trail artifact: signer returned no signature/commitments — refusing unsigned trail');
  }
  const envelope = {
    ...canonicalTrailFields(fields),
    signature: sig.signature,
    sigCommitments: sig.commitments,
  };
  return wrapWithChecksum(envelope, PROTOCOL_DOMAIN.BATTO);
}

/**
 * Verify a sealed trail artifact, in cost order: structure → YPC-27 transport
 * integrity → Hourglass cryptographic proof. First failure wins; no silent
 * fallthrough.
 * @param {Object} artifact
 * @param {(message: string, signatureJson: string, commitments: Object) => Promise<{valid: boolean, epoch?: number}>} verify
 *   injected Hourglass verifier — production: avothBridge.hourglassVerify
 * @returns {Promise<{valid: boolean, reason?: string, payload?: Object, sigEpoch?: number}>}
 */
export async function verifyTrailArtifact(artifact, verify) {
  const structure = validateTrailStructure(artifact);
  if (!structure.valid) return { valid: false, reason: structure.reason };

  const { valid: integrityOk } = unwrapWithChecksum(artifact, PROTOCOL_DOMAIN.BATTO);
  if (!integrityOk) return { valid: false, reason: 'CHECKSUM_MISMATCH' };

  const payload = {};
  for (const key of BATTO_PAYLOAD_KEYS) payload[key] = artifact[key];
  const canonical = canonicalTrailPayload(payload);
  const result = await verify(canonical, artifact.signature, artifact.sigCommitments)
    .catch(() => ({ valid: false }));
  if (!result?.valid) return { valid: false, reason: 'SIGNATURE_INVALID' };

  return { valid: true, payload, sigEpoch: result.epoch ?? null };
}

// =============================================================================
// ATTESTATION ARTIFACTS — witnessed operator acts, recorded as what they were
// =============================================================================
// The landing trail seals where the node HAS been. Attestation artifacts seal
// what the mesh AGREED to: the operator's sovereign consent and the armed
// round itself. Same doctrine, same envelope discipline — strict key sets,
// canonical signing, fail-fast construction — discriminated by artifactType,
// which rides inside the signed payload so it cannot be stripped or swapped.
// The payoff is cold-boot truth: on restart the node verifies disk reality
// against attested provenance — a trojan staged during the power-off window
// cannot match the consent binding, and cannot forge the chain either,
// because the signing keys are hardware-bound and the witnesses are other
// machines.

export const ATTESTATION_SCHEMAS = Object.freeze({
  'upgrade:consent': Object.freeze([
    'artifactType',    // discriminator — signed, unforgeable
    'targetEpoch',     // canonical epoch of the round consented to
    'packageSha256',   // THE binding — what the operator consented to, exactly
    'newCodeHash',     // codebase hash of the accepted offer
    'consentedAt',     // ISO timestamp of the operator's act
    'persistentId',    // signer continuity identity
    'nodeId',          // signer node id
  ]),
  'upgrade:round-armed': Object.freeze([
    'artifactType',
    'targetEpoch',
    'packageSha256',
    'consentingPeers', // sorted peer ids — the quorum evidence
    'consentCloseMs',  // the delivered window, as agreed
    'armedAt',         // ISO timestamp of quorum formation
    'persistentId',
    'nodeId',
  ]),
});

const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})$/;

function canonicalAttestationFields(type, fields) {
  const schema = ATTESTATION_SCHEMAS[type];
  const canon = {};
  for (const key of schema) canon[key] = fields[key] ?? null;
  return canon;
}

export function canonicalAttestationPayload(type, fields) {
  return JSON.stringify(canonicalAttestationFields(type, fields));
}

/**
 * Structural validation for attestation artifacts — same strictness doctrine
 * as the landing trail: exact key set, correct types, ISO timestamps.
 */
export function validateAttestationStructure(artifact) {
  if (!artifact || typeof artifact !== 'object' || Array.isArray(artifact)) {
    return { valid: false, reason: 'NOT_AN_OBJECT' };
  }
  const type = artifact.artifactType;
  const schema = ATTESTATION_SCHEMAS[type];
  if (!schema) return { valid: false, reason: 'ARTIFACT_TYPE_UNKNOWN' };
  const keys = Object.keys(artifact).sort();
  const expected = [...schema, 'signature', 'sigCommitments', 'ypc27'].sort();
  if (keys.length !== expected.length || !keys.every((k, i) => k === expected[i])) {
    return { valid: false, reason: 'KEY_SET_MISMATCH' };
  }
  if (typeof artifact.targetEpoch !== 'number') return { valid: false, reason: 'TARGET_EPOCH_INVALID' };
  if (typeof artifact.packageSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(artifact.packageSha256)) {
    return { valid: false, reason: 'PACKAGE_SHA_INVALID' };
  }
  if (typeof artifact.persistentId !== 'string' || !artifact.persistentId) return { valid: false, reason: 'PERSISTENT_ID_INVALID' };
  if (typeof artifact.nodeId !== 'string' || !artifact.nodeId) return { valid: false, reason: 'NODE_ID_INVALID' };
  if (typeof artifact.signature !== 'string' || !artifact.signature) return { valid: false, reason: 'SIGNATURE_MISSING' };
  if (!artifact.sigCommitments || typeof artifact.sigCommitments !== 'object') return { valid: false, reason: 'COMMITMENTS_MISSING' };
  if (type === 'upgrade:consent') {
    if (typeof artifact.newCodeHash !== 'string' || !/^[a-f0-9]{64}$/.test(artifact.newCodeHash)) {
      return { valid: false, reason: 'CODE_HASH_INVALID' };
    }
    if (typeof artifact.consentedAt !== 'string' || !ISO_RE.test(artifact.consentedAt)) {
      return { valid: false, reason: 'CONSENTED_AT_INVALID' };
    }
  }
  if (type === 'upgrade:round-armed') {
    if (!Array.isArray(artifact.consentingPeers) || !artifact.consentingPeers.every(p => typeof p === 'string')) {
      return { valid: false, reason: 'CONSENTING_PEERS_INVALID' };
    }
    if (typeof artifact.consentCloseMs !== 'number') return { valid: false, reason: 'CONSENT_CLOSE_INVALID' };
    if (typeof artifact.armedAt !== 'string' || !ISO_RE.test(artifact.armedAt)) {
      return { valid: false, reason: 'ARMED_AT_INVALID' };
    }
  }
  return { valid: true };
}

/**
 * Seal an attestation artifact — same construction doctrine as the landing
 * trail: refuse structurally invalid attestations BEFORE signing, since a
 * defect under a valid signature is permanent.
 */
export async function createAttestationArtifact(type, fields, sign) {
  if (!ATTESTATION_SCHEMAS[type]) {
    throw new Error(`attestation artifact: unknown type ${type}`);
  }
  const canon = canonicalAttestationFields(type, fields);
  // consentingPeers canonicalizes sorted — the quorum set is order-independent
  if (Array.isArray(canon.consentingPeers)) canon.consentingPeers = [...canon.consentingPeers].sort();
  const structure = validateAttestationStructure({
    ...canon, signature: 'x', sigCommitments: {}, ypc27: 'x',
  });
  if (!structure.valid) {
    throw new Error(`attestation artifact: refusing to seal structurally invalid attestation — ${structure.reason}`);
  }
  const canonical = JSON.stringify(canon);
  const sig = await sign(canonical);
  if (!sig?.signature || !sig?.commitments) {
    throw new Error('attestation artifact: signer returned no signature/commitments — refusing unsigned attestation');
  }
  const envelope = {
    ...canon,
    signature: sig.signature,
    sigCommitments: sig.commitments,
  };
  return wrapWithChecksum(envelope, PROTOCOL_DOMAIN.BATTO);
}

/**
 * Verify an attestation artifact — cost order: structure, YPC-27, Hourglass.
 */
export async function verifyAttestationArtifact(artifact, verify) {
  const structure = validateAttestationStructure(artifact);
  if (!structure.valid) return { valid: false, reason: structure.reason };
  const unwrapped = unwrapWithChecksum(artifact, PROTOCOL_DOMAIN.BATTO);
  if (!unwrapped.valid) return { valid: false, reason: 'YPC27_INVALID' };
  const canon = {};
  for (const key of ATTESTATION_SCHEMAS[artifact.artifactType]) canon[key] = artifact[key] ?? null;
  const verdict = await verify(JSON.stringify(canon), artifact.signature, artifact.sigCommitments);
  if (!verdict?.valid) return { valid: false, reason: 'SIGNATURE_INVALID' };
  return { valid: true, payload: canon, sigEpoch: verdict.epoch };
}

function canonicalTrailFields(fields) {
  const out = {};
  for (const key of BATTO_PAYLOAD_KEYS) out[key] = fields[key] ?? null;
  return out;
}
