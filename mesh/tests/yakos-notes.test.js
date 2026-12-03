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

const { notifyUpgradeOffer } = await import('../yakos-notes.js');

describe('yakos-notes upgrade consent surface', () => {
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
            try { captured.push(JSON.parse(line)); } catch { /* ignore */ }
            // the real daemon acks each note — postNote awaits it
            conn.write(JSON.stringify({ ok: true }) + '\n');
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
});
