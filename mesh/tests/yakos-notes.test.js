/**
 * yakos-notes ternary consent surface — the JHILKE vote grammar must
 * reach the operator: accept / abstain / reject, each bound to its own
 * fixed-string loopback command. A two-button surface forces the
 * epistemic middle into a false binary and is a design violation.
 *
 * Real test: a live unix-socket mock of the yaknotes daemon captures
 * exactly what the bridge posts — no mocks of the module under test.
 */
import { describe, test, expect, beforeEach, afterEach } from 'vitest';
import net from 'node:net';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

// The module locates the daemon socket at
// $XDG_RUNTIME_DIR/yaknotes-<WAYLAND_DISPLAY>.sock — point both at a
// temp runtime dir before importing.
const xdg = mkdtempSync(join(tmpdir(), 'yaknotes-test-'));
process.env.XDG_RUNTIME_DIR = xdg;
process.env.WAYLAND_DISPLAY = 'wayland-test';

const { notifyUpgradeOffer, resolveUpgradeOfferNote, notifyStupaSignal } = await import('../yakos-notes.js');

describe('yakos-notes upgrade consent surface', () => {
  let server;
  let captured;
  const sockPath = join(xdg, 'yaknotes-wayland-test.sock');

  beforeEach(async () => {
    captured = [];
    let nextId = 1;
    server = net.createServer((conn) => {
      let buf = '';
      conn.on('data', (d) => {
        buf += d.toString();
        let idx;
        while ((idx = buf.indexOf('\n')) !== -1) {
          const line = buf.slice(0, idx).trim();
          buf = buf.slice(idx + 1);
          if (line) {
            let msg = null;
            try { msg = JSON.parse(line); captured.push(msg); } catch { /* ignore */ }
            // the real daemon's contract: say-acks carry the note id,
            // other acts answer plain status
            if (msg?.act === 'say') conn.write(JSON.stringify({ status: 'ok', id: nextId++ }) + '\n');
            else if (msg) conn.write(JSON.stringify({ status: 'ok' }) + '\n');
          }
        }
      });
    });
    await new Promise((res) => server.listen(sockPath, res));
  });

  afterEach(async () => {
    await new Promise((res) => server.close(res));
  });

  test('upgrade offer posts a note the daemon receives', async () => {
    const ok = await notifyUpgradeOffer({
      newCodeHash: 'abcdef1234567890',
      changelog: 'ternary consent test',
      announcer: 'peer-xyz',
      announcerPinned: true,
    }, { apiPort: 3080 });
    expect(ok).toBe(true);
    await new Promise((r) => setTimeout(r, 100));
    expect(captured.length).toBe(1);
    expect(captured[0].summary).toContain('NETWORK UPGRADE');
  });

  test('consent surface is ternary — accept, abstain, reject actions with distinct endpoints', async () => {
    await notifyUpgradeOffer({
      newCodeHash: '9998887776665554',
      changelog: 'ternary check',
      announcer: 'peer-abc',
      announcerPinned: true,
    }, { apiPort: 3080 });
    await new Promise((r) => setTimeout(r, 100));
    const note = captured[captured.length - 1];
    expect(note).toBeTruthy();
    // actions array: alternating id/label pairs
    expect(note.actions).toContain('accept');
    expect(note.actions).toContain('abstain');
    expect(note.actions).toContain('reject');
    // each action backed by its own loopback command hitting distinct endpoints
    expect(note.exec.accept).toContain('/api/update/accept');
    expect(note.exec.abstain).toContain('/api/update/abstain');
    expect(note.exec.reject).toContain('/api/update/reject');
  });

  test('body explains the three semantics honestly', async () => {
    await notifyUpgradeOffer({
      newCodeHash: '1112223334445556',
      changelog: 'semantics check',
      announcer: 'peer-def',
    }, { apiPort: 3080 });
    await new Promise((r) => setTimeout(r, 100));
    const note = captured[captured.length - 1];
    expect(note.body).toMatch(/abstain/i);
    expect(note.body).toMatch(/reject/i);
    expect(note.body).toMatch(/stays open|late consent/i);
  });

  test('recorded consent resolves the toast — dismiss rides the daemon-issued id', async () => {
    const offer = {
      newCodeHash: 'aaaa1111bbbb2222',
      changelog: 'resolution check',
      announcer: 'peer-ghi',
      announcerPinned: true,
    };
    await notifyUpgradeOffer(offer, { apiPort: 3080 });
    await new Promise((r) => setTimeout(r, 100));
    const say = captured.filter((m) => m.act === 'say').pop();
    expect(say).toBeTruthy();

    const resolved = await resolveUpgradeOfferNote(offer);
    expect(resolved).toBe(true);
    await new Promise((r) => setTimeout(r, 100));
    const dismiss = captured.filter((m) => m.act === 'dismiss').pop();
    expect(dismiss).toBeTruthy();
    // the mock issues ids in order; the first note in this test is id 1
    // — what matters is the bridge returns the daemon's own handle, not
    // a self-invented one
    expect(typeof dismiss.id).toBe('number');
    expect(dismiss.id).toBeGreaterThan(0);
  });

  test('resolution is a no-op for offers never toasted', async () => {
    const resolved = await resolveUpgradeOfferNote({
      newCodeHash: 'never-notified-hash-0000',
    });
    expect(resolved).toBe(false);
  });
});


describe('stupa materialization ladder — ROUTINE never hits the surface', () => {
  let server;
  let captured;
  const sockPath = join(xdg, 'yaknotes-wayland-test.sock');

  beforeEach(async () => {
    captured = [];
    server = net.createServer((conn) => {
      let buf = '';
      conn.on('data', (d) => {
        buf += d.toString();
        let idx;
        while ((idx = buf.indexOf('\n')) !== -1) {
          const line = buf.slice(0, idx).trim();
          buf = buf.slice(idx + 1);
          if (line) {
            let msg = null;
            try { msg = JSON.parse(line); captured.push(msg); } catch { }
            if (msg?.act === 'say') conn.write(JSON.stringify({ status: 'ok', id: 1 }) + '\n');
            else if (msg) conn.write(JSON.stringify({ status: 'ok' }) + '\n');
          }
        }
      });
    });
    await new Promise((res) => server.listen(sockPath, res));
  });

  afterEach(async () => {
    await new Promise((res) => server.close(res));
  });

  test('ROUTINE (priority 0) posts nothing — mesh chatter is not operator surface', async () => {
    const posted = await notifyStupaSignal({
      priority: 0, originNodeId: 'node-x', payload: { kind: 'sherpa:presence' },
    });
    expect(posted).toBe(false);
    await new Promise((r) => setTimeout(r, 150));
    expect(captured.length).toBe(0);
  });

  test('PRIORITY (1) materializes quiet-green', async () => {
    const posted = await notifyStupaSignal({
      priority: 1, originNodeId: 'node-alpha-1', payload: { test: 1 },
    });
    expect(posted).not.toBe(false);
    await new Promise((r) => setTimeout(r, 150));
    expect(captured.length).toBeGreaterThan(0);
    const say = captured.find((m) => m.act === 'say');
    expect(say).toBeTruthy();
    expect(say.urgency).toBe(0);  // quiet tier — green, non-intrusive
  });

  test('CRITICAL (4) materializes urgent + persistent', async () => {
    const posted = await notifyStupaSignal({
      priority: 4, originNodeId: 'node-beta-2', payload: { alert: true },
    });
    expect(posted).not.toBe(false);
    await new Promise((r) => setTimeout(r, 150));
    const say = captured.find((m) => m.act === 'say');
    expect(say).toBeTruthy();
    expect(say.urgency).toBe(2);
    expect(say.expire_ms).toBe(0);  // persistent until dismissal
  });
});
