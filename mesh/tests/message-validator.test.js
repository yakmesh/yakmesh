/**
 * message-validator — the ANNEX container cap. The encrypted envelope
 * cannot know what type it carries (the type is inside the ciphertext),
 * so the container must admit the largest legitimate inner payload plus
 * PQ envelope overhead. Measuring it against the gossip fallback made
 * the designed tme_slice/data allowance unreachable through the encrypted
 * channel — 2026-12-03: round-7 upgrade slices (451KB, correctly sized
 * per update-transfer.js design) rejected wholesale on the receiver.
 */
import { describe, test, expect } from 'vitest';
import { MessageValidator } from '../message-validator.js';

describe('annex container cap', () => {
  test('annex envelope admits the designed tme_slice wire size (~451KB)', () => {
    const v = new MessageValidator();
    // simulate the measured round-7 envelope: 451362 bytes serialized
    const envelope = { type: 'annex', ciphertext: 'x'.repeat(451000) };
    const result = v.validateStructure(envelope, 'annex');
    expect(result.valid).toBe(true);
  });

  test('annex cap still bounds abuse — oversized containers reject', () => {
    const v = new MessageValidator();
    const envelope = { type: 'annex', ciphertext: 'x'.repeat(600 * 1024) };
    const result = v.validateStructure(envelope, 'annex');
    expect(result.valid).toBe(false);
  });

  test('gossip class unchanged — small-class discipline preserved', () => {
    const v = new MessageValidator();
    const msg = { type: 'gossip', data: 'x'.repeat(300 * 1024) };
    const result = v.validateStructure(msg, 'gossip');
    expect(result.valid).toBe(false);
  });

  test('post-decrypt inner type still enforced at its own class', () => {
    const v = new MessageValidator();
    // inner tme_slice within its 512KB class passes…
    const okSlice = { type: 'tme_slice', data: 'x'.repeat(400 * 1024) };
    expect(v.validateStructure(okSlice, 'tme_slice').valid).toBe(true);
    // …and beyond it fails — the container cap never weakens inner governance
    const bigSlice = { type: 'tme_slice', data: 'x'.repeat(600 * 1024) };
    expect(v.validateStructure(bigSlice, 'tme_slice').valid).toBe(false);
  });
});
