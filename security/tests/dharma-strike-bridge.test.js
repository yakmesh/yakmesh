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
 * as defined in the YAKMESH NETWORK ENGINE LICENSE AGREEMENT, v. 1.0.
 *
 * "The standard is binary. The reality is ternary. The resonance is 432."
 */
/**
 * DHARMA→STRIKE bridge — sim-lane tests against a real StrikeRegistry.
 */

import { describe, test, expect, beforeEach } from 'vitest';
import { DharmaStrikeBridge } from '../dharma-strike-bridge.js';
import { StrikeRegistry } from '../strike-system.js';

let registry;
let bridge;

const HWFP = 'hwfp-offender-abc';
const NODE = 'node-offender-abc';

function violation(severity, categoryId = 'TEST_CATEGORY', action = 'BLOCK') {
  return {
    action,
    violations: [{ categoryId, severity, matchType: 'universal' }],
  };
}

beforeEach(() => {
  registry = new StrikeRegistry();
  bridge = new DharmaStrikeBridge({ strikeRegistry: registry });
});

describe('severity scaling — the designer\'s doctrine', () => {
  test('CRITICAL violation issues an immediate strike', () => {
    const out = bridge.handleViolation(violation('critical', 'CHILD_EXPLOITATION'), {
      hardwareFingerprint: HWFP, nodeId: NODE,
    });
    expect(out.strikeIssued).toBe(true);
    expect(out.reason).toBe('STRIKE_ISSUED');
    expect(registry.getRecord(HWFP).strikeCount).toBe(1);
  });

  test('HIGH violation issues an immediate strike', () => {
    const out = bridge.handleViolation(violation('high', 'VIOLENCE_INCITEMENT'), {
      hardwareFingerprint: HWFP, nodeId: NODE,
    });
    expect(out.strikeIssued).toBe(true);
  });

  test('LOW violation never strikes', () => {
    const out = bridge.handleViolation(violation('low', 'SPAM', 'LOG'), {
      hardwareFingerprint: HWFP, nodeId: NODE,
    });
    expect(out.strikeIssued).toBe(false);
    expect(out.reason).toBe('BELOW_REPUTATIONAL_THRESHOLD');
    expect(registry.getRecord(HWFP)).toBeNull();
  });

  test('MEDIUM escalates only on repetition — once is human, pattern is intent', () => {
    const ctx = { hardwareFingerprint: HWFP, nodeId: NODE };
    const v = violation('medium', 'FINANCIAL_FRAUD', 'WARN');

    const first = bridge.handleViolation(v, ctx);
    expect(first.strikeIssued).toBe(false);
    expect(first.reason).toBe('MEDIUM_RECORDED_BELOW_ESCALATION');
    expect(first.repetitions).toBe(1);

    const second = bridge.handleViolation(v, ctx);
    expect(second.strikeIssued).toBe(false);
    expect(second.repetitions).toBe(2);

    const third = bridge.handleViolation(v, ctx);
    expect(third.strikeIssued).toBe(true);
    expect(registry.getRecord(HWFP).strikeCount).toBe(1);

    // ledger resets: the next strike requires a fresh pattern
    const fourth = bridge.handleViolation(v, ctx);
    expect(fourth.strikeIssued).toBe(false);
    expect(fourth.repetitions).toBe(1);
  });

  test('no violations is a no-op', () => {
    const out = bridge.handleViolation({ action: 'ALLOW', violations: [] }, {});
    expect(out.strikeIssued).toBe(false);
    expect(out.reason).toBe('NO_VIOLATIONS');
  });
});

describe('identity discipline', () => {
  test('userId resolves as nodeId — chatters are mesh identities', () => {
    const out = bridge.handleViolation(violation('critical'), { userId: NODE });
    expect(out.strikeIssued).toBe(true);
    expect(registry.getRecord(NODE).strikeCount).toBe(1);
  });

  test('unresolvable identity surfaces but never strikes', () => {
    let surfaced = null;
    const b = new DharmaStrikeBridge({
      strikeRegistry: registry,
      onUnresolvable: (ev) => { surfaced = ev; },
    });
    const out = b.handleViolation(violation('critical'), {});
    expect(out.strikeIssued).toBe(false);
    expect(out.reason).toBe('IDENTITY_UNRESOLVABLE');
    expect(surfaced).not.toBeNull();
    expect(registry.recordCount ?? registry.records.size).toBe(registry.records.size);
    expect(registry.records.size).toBe(0);
  });

  test('custom resolver is honored', () => {
    const b = new DharmaStrikeBridge({
      strikeRegistry: registry,
      resolveIdentity: (ctx) => ctx.gumbaMember
        ? { hardwareFingerprint: ctx.gumbaMember.hwfp, nodeId: ctx.gumbaMember.nodeId }
        : {},
    });
    const out = b.handleViolation(violation('high'), {
      gumbaMember: { hwfp: HWFP, nodeId: NODE },
    });
    expect(out.strikeIssued).toBe(true);
    expect(registry.getRecord(HWFP).strikeCount).toBe(1);
  });
});

describe('evidence hygiene', () => {
  test('strike evidence never carries the harmful content itself', () => {
    bridge.handleViolation(violation('critical', 'CHILD_EXPLOITATION'), {
      hardwareFingerprint: HWFP, nodeId: NODE,
    });
    const rec = registry.getRecord(HWFP);
    const serialized = JSON.stringify(rec.toJSON ? rec.toJSON() : rec);
    expect(serialized).not.toMatch(/content/i);
    expect(serialized).toMatch(/dharma/);
    expect(serialized).toMatch(/CHILD_EXPLOITATION/);
  });

  test('strike one grants the graduated consequence ladder (fresh start, not exile)', () => {
    const out = bridge.handleViolation(violation('critical'), {
      hardwareFingerprint: HWFP, nodeId: NODE,
    });
    // strike 1 = WARNING — trust multiplier reduced, participation intact
    expect(out.level).toBe(1);
    expect(out.consequences.canParticipate).toBe(true);
  });

  test('banned hardware refuses further strikes cleanly', () => {
    const ctx = { hardwareFingerprint: HWFP, nodeId: NODE };
    const v = violation('critical');
    bridge.handleViolation(v, ctx);
    bridge.handleViolation(v, ctx);
    bridge.handleViolation(v, ctx);
    expect(registry.getRecord(HWFP).level).toBe(3); // BANNED
    const out = bridge.handleViolation(v, ctx);
    expect(out.strikeIssued).toBe(false);
  });
});
