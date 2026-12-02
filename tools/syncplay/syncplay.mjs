#!/usr/bin/env node
// syncplay — synchronized clip playback across meshed yakmesh nodes.
// The mesh you can SEE and HEAR: two nodes start the same clip frame-locked,
// tunneled or not — proof the data plane is real, in the most direct senses.
//
//   node syncplay.mjs listen [clip]             — wait for a start signal
//   node syncplay.mjs start <peer-vip> [clip]   — measure clock offset, then
//                                                 start both ends together
//
// clip defaults to ./yakmesh-sync-test.mp4 beside this script. mpv preferred,
// ffplay fallback. Clock sync: 5 UDP echo probes, Cristian's algorithm —
// typically within ~20ms on a LAN mesh, far below human A/V perception.
import dgram from 'node:dgram';
import net from 'node:net';
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const PORT_UDP = 9779, PORT_TCP = 9780;
const here = dirname(fileURLToPath(import.meta.url));
const mode = process.argv[2];

function findPlayer() {
  for (const p of ['mpv', 'ffplay']) {
    try {
      const r = spawn('which', [p], { stdio: 'pipe' });
      r.on('error', () => {});
      // sync check is awkward — prefer mpv if the file exists in PATH dirs
    } catch {}
  }
  return null; // resolved async in playAt()
}
function pickPlayer(cb) {
  const probe = spawn('sh', ['-c', 'command -v mpv || command -v ffplay']);
  let out = '';
  probe.stdout.on('data', d => out += d);
  probe.on('close', () => cb((out.trim().split('\n')[0] || '').trim() || null));
}

function playAt(localStartMs, clip) {
  pickPlayer(player => {
    if (!player) { console.error('syncplay: no mpv/ffplay found — install mpv'); process.exit(1); }
    const wait = localStartMs - Date.now() - 350; // 350ms player startup bias
    const launch = () => {
      const args = player.includes('mpv')
        ? ['--really-quiet', '--no-terminal', clip]
        : ['-autoexit', '-loglevel', 'quiet', clip];
      spawn(player, args, { stdio: 'ignore', detached: true }).unref();
      console.log(`syncplay: launched at ${new Date().toISOString()}`);
    };
    if (wait > 0) setTimeout(launch, wait); else launch();
  });
}

if (mode === 'listen') {
  const clip = process.argv[3] || join(here, 'yakmesh-sync-test.mp4');
  if (!existsSync(clip)) { console.error('syncplay: clip not found: ' + clip); process.exit(1); }
  // UDP echo responder — the controller's clock probes bounce off us
  const udp = dgram.createSocket('udp4');
  udp.on('message', (msg, rinfo) => {
    if (msg[0] === 0x01) { // ping: echo back with our local time
      const now = Date.now();
      const rep = Buffer.alloc(9);
      rep[0] = 0x02;
      rep.writeBigInt64BE(BigInt(now), 1);
      udp.send(rep, rinfo.port, rinfo.address);
    }
  });
  udp.bind(PORT_UDP, () => console.log(`syncplay: listening — udp/${PORT_UDP} tcp/${PORT_TCP}, clip ${clip}`));
  // TCP start command
  const srv = net.createServer(sock => {
    let data = '';
    sock.on('data', d => data += d);
    sock.on('end', () => {
      try {
        const msg = JSON.parse(data);
        if (msg.cmd === 'start' && msg.startAtUnixMs) {
          const localStart = msg.startAtUnixMs - (msg.offsetMs || 0);
          console.log(`syncplay: start in ${Math.max(0, localStart - Date.now())}ms (offset ${msg.offsetMs}ms)`);
          playAt(localStart, clip);
        }
      } catch (e) { console.error('syncplay: bad start message', e.message); }
    });
  });
  srv.listen(PORT_TCP);
} else if (mode === 'start') {
  const peer = process.argv[3];
  const clip = process.argv[4] || join(here, 'yakmesh-sync-test.mp4');
  if (!peer) { console.error('usage: syncplay.mjs start <peer-vip> [clip]'); process.exit(1); }
  if (!existsSync(clip)) { console.error('syncplay: clip not found: ' + clip); process.exit(1); }
  // 5 UDP probes — Cristian's algorithm for clock offset
  const udp = dgram.createSocket('udp4');
  const samples = [];
  udp.on('message', msg => {
    if (msg[0] !== 0x02 || msg.length < 9) return;
    const peerNow = Number(msg.readBigInt64BE(1));
    const rtt = Date.now() - samples.ts;
    const offset = peerNow - (Date.now() - rtt / 2);
    samples.push({ rtt, offset });
  });
  let sent = 0;
  samples.ts = Date.now();
  const probe = setInterval(() => {
    samples.ts = Date.now();
    udp.send(Buffer.from([0x01]), PORT_UDP, peer);
    if (++sent >= 5) {
      clearInterval(probe);
      setTimeout(finish, 400);
    }
  }, 150);
  function finish() {
    udp.close();
    if (samples.length === 0) {
      console.error(`syncplay: no echo from ${peer}:${PORT_UDP} — is the peer running 'syncplay.mjs listen'? mesh tunnel up?`);
      process.exit(1);
    }
    samples.sort((a, b) => a.rtt - b.rtt);
    const best = samples[0]; // lowest-rtt sample is the cleanest
    const startAt = Date.now() + 4000;
    console.log(`syncplay: mesh rtt ${best.rtt.toFixed(0)}ms, clock offset ${best.offset.toFixed(0)}ms — starting in 4s`);
    const payload = JSON.stringify({ cmd: 'start', startAtUnixMs: startAt, offsetMs: best.offset });
    const sock = net.createConnection(PORT_TCP, peer, () => {
      sock.end(payload);
      playAt(startAt, clip); // our own playback uses OUR clock directly
    });
    sock.on('error', e => { console.error('syncplay: tcp to peer failed:', e.message); process.exit(1); });
  }
} else {
  console.log('usage:\n  node syncplay.mjs listen [clip]\n  node syncplay.mjs start <peer-vip> [clip]');
}
