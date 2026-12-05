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
 * Trail artifact — sim-lane tests. Sign/verify are injected fakes mirroring
 * the avoth-bridge interface; live-bridge verification belongs to the
 * integration lane.
 */

import { describe, test, expect } from 'vitest';
import {
  canonicalTrailPayload,
  createTrailArtifact,
  verifyTrailArtifact,
  validateTrailStructure,
  BATTO_PAYLOAD_KEYS,
} from '../batto.js';
import { wrapWithChecksum, unwrapWithChecksum, PROTOCOL_DOMAIN } from '../../oracle/packet-checksum.js';

const FIELDS = {
  networkName: 'reveal-blind-grating',
  buildHash: 'f40d0c7bf089a622c50c36ffc9f08cc3',
  generation: 16,
  epoch: 59880831,
  direction: 'upgrade',
  landedAt: '2026-12-04T23:00:00.000Z',
  persistentId: 'persist-abl-162T',
  nodeId: 'node-abl-test',
};

// Fake hourglass: signs by reversing the message (deterministic, keyed to content)
const fakeSign = async (message) => ({
  signature: JSON.stringify({ sig: Buffer.from(message).reverse().toString('base64'), epoch: 42 }),
  commitments: { epoch: 42, commitments: { '0:0': 'deadbeef' } },
});
// Fake verifier: valid iff the signature is the reversal of the message
const fakeVerify = async (message, signatureJson) => {
  try {
    const sig = JSON.parse(signatureJson);
    return { valid: sig.sig === Buffer.from(message).reverse().toString('base64'), epoch: sig.epoch };
  } catch {
    return { valid: false };
  }
};

describe('canonicalTrailPayload', () => {
  test('fixed key order regardless of input order', () => {
    const shuffled = Object.fromEntries([...Object.entries(FIELDS)].reverse());
    expect(canonicalTrailPayload(shuffled)).toBe(canonicalTrailPayload(FIELDS));
    const keys = Object.keys(JSON.parse(canonicalTrailPayload(FIELDS)));
    expect(keys).toEqual([...BATTO_PAYLOAD_KEYS]);
  });

  test('null-normalizes missing fields', () => {
    const partial = canonicalTrailPayload({ networkName: 'x' });
    const parsed = JSON.parse(partial);
    expect(parsed.buildHash).toBeNull();
    expect(parsed.networkName).toBe('x');
  });
});

describe('createTrailArtifact + verifyTrailArtifact roundtrip', () => {
  test('sealed artifact verifies valid with correct payload', async () => {
    const artifact = await createTrailArtifact(FIELDS, fakeSign);
    expect(artifact.ypc27).toMatch(/^YPC27:v/);
    expect(artifact.signature).toBeTruthy();
    expect(artifact.sigCommitments).toBeTruthy();

    const result = await verifyTrailArtifact(artifact, fakeVerify);
    expect(result.valid).toBe(true);
    expect(result.payload.networkName).toBe('reveal-blind-grating');
    expect(result.payload.generation).toBe(16);
    expect(result.sigEpoch).toBe(42);
  });

  test('checksum covers the whole envelope and unwraps cleanly', async () => {
    const artifact = await createTrailArtifact(FIELDS, fakeSign);
    const { valid } = unwrapWithChecksum(artifact, PROTOCOL_DOMAIN.BATTO);
    expect(valid).toBe(true);
  });
});

describe('refusal paths — no silent degradation', () => {
  test('signer returning nothing throws — unsigned trail must not exist', async () => {
    await expect(createTrailArtifact(FIELDS, async () => null)).rejects.toThrow(/refusing unsigned trail/);
    await expect(createTrailArtifact(FIELDS, async () => ({ signature: 'x' }))).rejects.toThrow(/refusing unsigned trail/);
  });

  test('tampered payload fails at checksum before crypto', async () => {
    const artifact = await createTrailArtifact(FIELDS, fakeSign);
    artifact.networkName = 'evil-fork-network';
    const result = await verifyTrailArtifact(artifact, fakeVerify);
    expect(result.valid).toBe(false);
    expect(result.reason).toBe('CHECKSUM_MISMATCH');
  });

  test('valid envelope with wrong signature reaches SIGNATURE_INVALID', async () => {
    const artifact = await createTrailArtifact(FIELDS, fakeSign);
    // re-wrap a bad signature under a FRESH valid checksum — isolates the crypto layer
    const bad = { ...artifact, signature: JSON.stringify({ sig: 'AAAA', epoch: 42 }) };
    delete bad.ypc27;
    const rewrapped = wrapWithChecksum(bad, PROTOCOL_DOMAIN.BATTO);
    const result = await verifyTrailArtifact(rewrapped, fakeVerify);
    expect(result.valid).toBe(false);
    expect(result.reason).toBe('SIGNATURE_INVALID');
  });

  test('verifier throwing is treated as invalid, never as valid', async () => {
    const artifact = await createTrailArtifact(FIELDS, fakeSign);
    const result = await verifyTrailArtifact(artifact, async () => { throw new Error('bridge down'); });
    expect(result.valid).toBe(false);
    expect(result.reason).toBe('SIGNATURE_INVALID');
  });
});

describe('validateTrailStructure — NAMCHE-style binary gates', () => {
  test('unknown extra key invalidates (malleability surface)', async () => {
    const artifact = await createTrailArtifact(FIELDS, fakeSign);
    artifact.injectedNoise = 'x';
    expect(validateTrailStructure(artifact).reason).toBe('KEY_SET_MISMATCH');
  });

  test('missing key invalidates', async () => {
    const artifact = await createTrailArtifact(FIELDS, fakeSign);
    delete artifact.generation;
    expect(validateTrailStructure(artifact).reason).toBe('KEY_SET_MISMATCH');
  });

  test('bad direction invalidates', async () => {
    const artifact = await createTrailArtifact(FIELDS, fakeSign);
    artifact.direction = 'sideways';
    expect(validateTrailStructure(artifact).reason).toBe('DIRECTION_INVALID');
  });

  test('non-integer epoch invalidates', async () => {
    const artifact = await createTrailArtifact(FIELDS, fakeSign);
    artifact.epoch = 3.5;
    expect(validateTrailStructure(artifact).reason).toBe('EPOCH_INVALID');
  });

  test('non-object input rejected', () => {
    expect(validateTrailStructure(null).reason).toBe('NOT_AN_OBJECT');
    expect(validateTrailStructure([1, 2]).reason).toBe('NOT_AN_OBJECT');
  });
});
