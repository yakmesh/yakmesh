/**
 * GATE-MITM — TLS boundary termination (opt-in).
 *
 * The raw CONNECT/SOCKS tunnel carries the client's TLS byte-for-byte, which
 * means the client's TLS library fingerprint (JA4) and HTTP protocol reach
 * the edge verbatim. libsoup-through-CONNECT proved fatal: it forced
 * http/1.1, and challenge platforms score that profile bot-tier no matter
 * how human the operator is.
 *
 * MITM cuts the connection at the gate:
 *   browser --TLS--> gate (minted cert, local per-install CA)
 *   gate    --TLS h2--> origin (our client, our fingerprint)
 *
 * What the edge sees is OUR request — a uniform Node h2 fingerprint shared
 * by every meshed gate. Crowd identity instead of per-client identity: the
 * mesh literally becomes the browser's protocol voice.
 *
 * Trust: a per-install CA in data/gate-mitm/ (gitignored — the key never
 * leaves the machine). Clients trust the public cert; openssl does the
 * minting (no npm dep).
 *
 * Safety:
 *   - OFF unless YAKGATE_MITM is set: 'all' or a comma list of suffixes.
 *   - A client that refuses our handshake falls back to the raw tunnel —
 *     the pre-handshake bytes are replayed upstream, so untrusted clients
 *     degrade to today's behavior instead of breaking.
 *   - Still loopback-only by construction (the listener enforces it).
 *   - Plaintext exists only in-process; nothing is logged.
 */

import { spawn } from 'node:child_process';
import { appendFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import tls from 'node:tls';
import net from 'node:net';
import { once } from 'node:events';
import http from 'node:http';
import http2 from 'node:http2';
import { fileURLToPath } from 'node:url';
import { dirname } from 'node:path';

import { createLogger } from '../utils/logger.js';

const log = createLogger('server:gate-mitm');

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const DIR = join(ROOT, 'data/gate-mitm');

// h1 hop headers the client sends that are illegal inside h2 (or identity).
const DROP_REQ = new Set([
  'connection', 'keep-alive', 'proxy-connection', 'proxy-authorization',
  'transfer-encoding', 'upgrade', 'host', 'te', 'trailer',
]);
const DROP_RES = new Set([
  'connection', 'keep-alive', 'transfer-encoding', 'upgrade',
  'proxy-authenticate', 'proxy-authorization',
]);

// Chrome emits request headers in a canonical order — forwarding the
// client's own order leaks a non-Chrome ordering into the h2 HEADERS
// frame (header order is an akamai h2 fingerprint element). Rank map
// mirrors Chrome's layout; unlisted headers slot after the standard
// block, cookie always last.
const H_RANK = {
  'cache-control': 5, 'pragma': 6, 'dnt': 7, 'content-length': 8,
  'sec-ch-ua': 10, 'sec-ch-ua-mobile': 11, 'sec-ch-ua-platform': 12,
  'sec-ch-ua-arch': 13, 'sec-ch-ua-bitness': 14,
  'sec-ch-ua-full-version': 15, 'sec-ch-ua-full-version-list': 16,
  'sec-ch-ua-model': 17, 'sec-ch-ua-wow64': 18,
  'sec-ch-ua-form-factors': 19,
  'upgrade-insecure-requests': 30,
  'origin': 35, 'content-type': 36,
  'user-agent': 40, 'accept': 50,
  'sec-fetch-site': 60, 'sec-fetch-mode': 61,
  'sec-fetch-user': 62, 'sec-fetch-dest': 63,
  'referer': 70,
  'accept-encoding': 80, 'accept-language': 90,
  'priority': 95,
  'cookie': 200,
};

// async spawn — spawnSync here would stall the whole event loop (every
// proxied request on the box) for the duration of the mint.
const sh = (args, input) => new Promise((resolve, reject) => {
  const p = spawn('openssl', args, { timeout: 15000 });
  const out = [], err = [];
  p.stdout.on('data', d => out.push(d));
  p.stderr.on('data', d => err.push(d));
  p.on('error', reject);
  p.on('close', code => code === 0
    ? resolve(Buffer.concat(out))
    : reject(new Error('openssl ' + args[0] + ': ' + Buffer.concat(err).toString().trim())));
  if (input) p.stdin.write(input);
  p.stdin.end();
});

export class GateMitm {
  constructor() {
    const mode = (process.env.YAKGATE_MITM || '').trim();
    this.all = mode === 'all';
    this.hosts = new Set(
      this.all || !mode ? [] : mode.split(',').map(s => s.trim().toLowerCase()).filter(Boolean));
    this._ca = null;
    this._ctx = new Map();      // host -> SecureContext (minted cert)
    this._sess = new Map();     // origin key -> http2.ClientHttp2Session
    this._pend = new Map();     // origin key -> in-flight session Promise
    // Upstream TLS offload: yaktls (native/yaktls) is a loopback dialer that
    // terminates upstream TLS with a uTLS Chrome parrot — Node's OpenSSL
    // ClientHello is JA3/JA4-distinguishable from every real browser and
    // challenge platforms score it bot-tier (auth.hostinger.com logins
    // died here). YAKGATE_UTLS=host:port enables it; absent, the legacy
    // tls.connect leg below is used (shared hosting has no Go runtime).
    // the yaktls shim is opt-in, not default: measured 2026-12-01 —
    // shim leg 4.5x slower than legacy TLS on kernel.org, ALPN broken
    // (h1/none where edges serve h2), false-positive skip-learning.
    // YAKGATE_UTLS_HOSTS=host,host re-enables it for proven-needed hosts.
    this._utlsHosts = new Set((process.env.YAKGATE_UTLS_HOSTS || '').split(',')
      .map(s => s.trim().toLowerCase()).filter(Boolean));
    this._utls = (process.env.YAKGATE_UTLS || '').trim() || null;
    if (!this._utlsHosts.size) this._utlsActive = false;
    else this._utlsActive = true;
    // Hosts that fingerprint-gate the h2 edge — Microsoft refuses our
    // ClientHello on the login plane (ALPN absent → protocol error).
    // MITM there can only fail closed; the raw tunnel keeps the hop
    // honest AND keeps auth traffic end-to-end — never terminate a
    // login plane. Env-tunable: YAKGATE_MITM_SKIP=host,host — and
    // auto-learned at session connect when h2 is refused.
    // 2026-11-28: skips widened from bare login hosts to the whole
    // service domains. A token issued over the raw-tunnel client
    // fingerprint was being consumed on the MITM'd app planes
    // (outlook.live.com, discord.com) — Outlook StartupData 401'd
    // (BootResult: fail) and the auth redirect looped forever.
    // Cookies/session tokens are domain-scoped, so the whole domain
    // keeps one fingerprint end-to-end. Public CDNs (office.net,
    // discordapp.*) stay MITM'd — no auth rides them.
    this.skip = new Set(('live.com,microsoftonline.com,windows.net,'
      + 'microsoft.com,live-int.com,msauth.net,msftauth.net,'
      + 'office.com,office365.com,office.net,live.net,'
      // office.net/live.net are NOT pure CDN — attachments.office.net and
      // attachment.outlook.live.net carry auth-scoped item/attachment
      // content (OWA GetFileAttachment redirects there); leaving them
      // MITM'd split the fingerprint again → "can't be displayed".
      // outlook.com/cloud.microsoft are the Monarch API + identity statics
      // planes (autodiscover.*, microsoftonline-p.com) — same perimeter.
      + 'outlook.com,cloud.microsoft,microsoftonline-p.com,'
      + 'msftidentity.com,msidentity.com,'
      + 'discord.com,discord.gg,'
      // google perimeter: gmail "account temporarily unavailable" was the
      // same class of refusal as outlook's StartupData 401 — google's risk
      // engine fingerprints the upstream leg, and token calls fan out to
      // googleapis.com/googleusercontent.com which must share the
      // fingerprint the token was issued on.
      + 'google.com,googleapis.com,googleusercontent.com,'
      + 'gmail.com,youtube.com,'
      // cloudflare challenge perimeter (hostinger hpanel login loop,
      // 2026-12-08): analyzed fully — cf_clearance issued in the
      // challenges.cloudflare.com iframe never validated at the site edge
      // under split fingerprints. NOT skipped: the resolution is the uTLS
      // leg (YAKGATE_UTLS_HOSTS) — MITM the whole perimeter so the wire is
      // chrome-coherent end-to-end, the 2026-11-29 proven path.
      // media plane must share the page plane's fingerprint end-to-end:
      // the watch page rides the google-perimeter skip while a MITM'd
      // CDN stream presents a different TLS/h2 shape — exactly the
      // discontinuity YouTube's server-side stream protection rejects
      // (ump.spsrejectfailure after a ~60s grace window, 2026-12-01).
      // learned per-edge-host skips only cover one rrN host each;
      // the whole family rides raw, coherent with the page.
      + 'googlevideo.com,ytimg.com,ggpht.com,youtube-nocookie.com,'
      + 'youtubei.com,youtubeembeddedplayer.com,youtubekids.com'
      + '').split(','));
    for (const h of (process.env.YAKGATE_MITM_SKIP || '').split(',')) {
      const t = h.trim().toLowerCase(); if (t) this.skip.add(t);
    }
    // explicit-host unskip — beats suffix skips. YAKGATE_MITM_UNSKIP=
    // outlook.live.com forces exactly that host through the MITM leg
    // (debug captures: full client wire incl Cookie, decrypted in-process).
    this.unskip = new Set(
      (process.env.YAKGATE_MITM_UNSKIP || '').split(',')
        .map(s => s.trim().toLowerCase()).filter(Boolean));
    this.dump = process.env.YAKGATE_MITM_DUMP || '';
    // redirect-loop learning — the outlook/gmail class of auth loops is a
    // LOGICAL failure, not a TLS one: the edge accepts our fingerprint but
    // the service's risk engine 302s us in circles. N redirects on one host
    // inside the window → skip (raw tunnel) for the rest of the process.
    this._redir = new Map();   // host -> { n, t0 }
    this._redirLearned = new Set();
    this._gcMint();            // fire-and-forget cert-store sweep
    // two inner servers, the TLSSocket routed by negotiated ALPN.
    // libsoup advertises h2-ONLY through SOCKS tunnels — an h1-only ALPN
    // list sends every client to the raw-tunnel fallback (client
    // fingerprint upstream → challenge loops). allowHTTP1-compat was
    // rejected: its inner h1 server crashes on upgrade requests fed
    // through emit(connection) (shouldUpgradeCallback).
    this._inner1 = http.createServer((req, res) => this._relay(req, res));
    this._inner1.on('upgrade', (req, sock, head) => {
      // WebSocket-over-MITM: WS can't ride the upstream h2 session — relay
      // it over a dedicated h1 TLS connection. The upgrade response is
      // passed through verbatim, then both directions raw-pipe. Turnstile's
      // proof channel (brunhild.challenges.cloudflare.com) lives here —
      // without this leg every managed challenge degrades to a re-challenge
      // loop.
      const host = String(req.headers.host || '').split(':')[0];
      const port = req.socket.yakPort || 443;
      const addrs = req.socket.yakAddrs || [];
      if (!host || host.toLowerCase() !== req.socket.yakHost || !addrs.length)
        { try { sock.destroy(); } catch {} return; }
      // upstream leg: same fingerprint logic as _session — yaktls when
      // configured (Turnstile's proof channel rides this exact leg),
      // legacy tls.connect otherwise.
      const attach = up => {
        // bound the whole upgrade handshake: an upstream that accepts
        // TLS but never answers the request would otherwise pin the
        // client socket forever — same wedge class as the accept stall.
        const wsT = setTimeout(() => drop(), 15000);
        if (wsT.unref) wsT.unref();
        const drop = () => { clearTimeout(wsT); try { sock.destroy(); } catch {}; try { up.destroy(); } catch {} };
        const ready = () => {
          const lines = [`${req.method} ${req.url} HTTP/1.1`];
          for (let i = 0; i < req.rawHeaders.length; i += 2)
            lines.push(`${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}`);
          up.write(lines.join('\r\n') + '\r\n\r\n');
          let done = false; const buf = [];
          const onHead = (c) => {
            buf.push(c);
            const t = Buffer.concat(buf);
            const eoh = t.indexOf('\r\n\r\n');
            if (eoh < 0) return;
            up.removeListener('data', onHead);
            if (done) return; done = true;
            clearTimeout(wsT);
            // pass the upgrade response through verbatim (101 or refusal —
            // honesty beats a hand-built 101 that lies about the outcome)
            sock.write(t.slice(0, eoh + 4));
            const rest = t.slice(eoh + 4);
            if (rest.length) up.unshift(rest);
            if (head?.length) up.write(head);
            sock.pipe(up); up.pipe(sock);
          };
          up.on('data', onHead);
          // _upSock pauses the socket after the CONNECT handshake (keeps
          // pipelined bytes buffered for the h2 path's unshift). The raw
          // h1 leg must resume it or onHead never sees the response —
          // Discord's 101 sat buffered while the browser hung.
          up.resume();
        };
        // a yaktls socket is already TLS-terminated — no secureConnect
        // will ever fire; the h1 request can be written immediately.
        if (up.yakPreTLS) ready(); else up.on('secureConnect', ready);
        up.on('error', drop); sock.on('error', drop);
      };
      const legacy = () => this._firstReachable(addrs, port)
        .then(a => attach(tls.connect({
          host: a || addrs[0], port, servername: host })));
      if (this._utls)
        this._upSock(addrs, port, host, 'h1').then(attach,
          e => { console.warn('[gate-mitm] ws ' + e.message + ' — legacy TLS');
                 legacy(); });
      else
        legacy();
    });
    this._inner2 = http2.createServer((req, res) => this._relay(req, res));
  }

  get enabled() { return this.all || this.hosts.size > 0; }

  shouldMitm(host) {
    if (!this.enabled || !host) return false;
    host = host.toLowerCase();
    if (this.unskip.has(host)) return true;
    for (const h of this.skip)
      if (host === h || host.endsWith('.' + h)) return false;
    if (this.all) return true;
    for (const h of this.hosts)
      if (host === h || host.endsWith('.' + h)) return true;
    return false;
  }

  // ---- CA + minted certs --------------------------------------------------

  async ca() {
    if (this._ca) return this._ca;
    const keyPath = join(DIR, 'ca.key'), crtPath = join(DIR, 'ca.crt');
    const algPath = join(DIR, 'ca.alg');
    const legacy = existsSync(crtPath) &&
      (!existsSync(algPath) || readFileSync(algPath, 'utf8').trim() !== 'ecdsa-p384');
    if (legacy) {
      // rotate off RSA: the CA is a local trust anchor — reinstall ca.crt
      // in any trust store that pinned the old one. Minted leaves die with it.
      log.warn('gate CA rotated RSA → ECDSA P-384 — reinstall ca.crt in trust stores');
      for (const f of ['ca.key', 'ca.crt', 'ca.srl']) {
        try { rmSync(join(DIR, f), { force: true }); } catch {}
      }
      try { rmSync(join(DIR, 'mint'), { recursive: true, force: true }); } catch {}
      this._ctx.clear();
    }
    if (!existsSync(keyPath) || !existsSync(crtPath)) {
      mkdirSync(DIR, { recursive: true, mode: 0o700 });
      await sh(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:secp384r1',
          '-sha384', '-days', '3650', '-nodes',
          '-keyout', keyPath, '-out', crtPath,
          '-subj', '/CN=YakGate Local CA/O=YakMesh',
          '-addext', 'basicConstraints=critical,CA:TRUE',
          '-addext', 'keyUsage=critical,keyCertSign,cRLSign']);
      writeFileSync(algPath, 'ecdsa-p384\n', { mode: 0o600 });
    }
    this._ca = { key: readFileSync(keyPath), cert: readFileSync(crtPath) };
    return this._ca;
  }

  async caCertPath() { await this.ca(); return join(DIR, 'ca.crt'); }

  async _ctxFor(host) {
    let ctx = this._ctx.get(host);
    if (ctx) return ctx;
    const ca = await this.ca();
    const mint = join(DIR, 'mint');
    mkdirSync(mint, { recursive: true, mode: 0o700 });
    const safe = host.replace(/[^a-z0-9.-]/gi, '_');
    const keyPath = join(mint, safe + '.key');
    const csrPath = join(mint, safe + '.csr');
    const crtPath = join(mint, safe + '.crt');
    if (!existsSync(crtPath)) {
      await sh(['req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:secp384r1', '-nodes',
          '-keyout', keyPath, '-out', csrPath, '-subj', '/CN=' + host]);
      const extPath = join(mint, safe + '.ext');
      writeFileSync(extPath,
        'subjectAltName=DNS:' + host + '\n' +
        'basicConstraints=critical,CA:FALSE\n' +
        'keyUsage=critical,digitalSignature\n' +
        'extendedKeyUsage=serverAuth\n');
      await sh(['x509', '-req', '-in', csrPath,
          '-CA', join(DIR, 'ca.crt'), '-CAkey', join(DIR, 'ca.key'),
          '-CAcreateserial', '-days', '825', '-sha384',
          '-extfile', extPath, '-out', crtPath]);
    }
    // leaf+CA as ONE concatenated PEM: the [a,b] array form makes OpenSSL's
    // key-matching walk the wrong cert (x509 key values mismatch).
    ctx = { key: readFileSync(keyPath),
            cert: Buffer.concat([readFileSync(crtPath),
                                 Buffer.from('\n'), ca.cert]) };
    this._ctx.set(host, ctx);
    return ctx;
  }

  // ---- the boundary cut ---------------------------------------------------

  /**
   * Caller has already written the tunnel-established reply (200 / SOCKS
   * granted) and unshifted any pre-read bytes. We hand the socket to a
   * tls.Server minting `host`'s cert; if the client aborts the handshake
   * (untrusted CA), `fallback()` replays `head` into a raw tunnel.
   */
  async attach(clientSock, host, port, addrs, fallback) {
    let fell = false;
    let acceptT = null;
    const fail = (why) => {
      if (fell) return; fell = true;
      clearTimeout(acceptT);
      // a silent fallback hides real breakage — degrade, but say why
      log.warn('' + host + ' → raw tunnel: ' + (why || '?'));
      try { clientSock.removeAllListeners('error'); } catch {}
      fallback();
    };
    const keyCert = await this._ctxFor(host).catch(() => null);
    if (!keyCert || fell) { fail('mint'); return; }
    // pass key/cert (not a prebuilt SecureContext): Node applies its
    // sigalgs/cipher defaults only when it builds the context itself — a
    // raw SecureContext on OpenSSL 3 negotiates zero sigalgs → alert 40.
    let srv;
    try {
      srv = tls.createServer({
        key: keyCert.key, cert: keyCert.cert,
        // h2 must be offered: SOCKS-tunneled clients advertise h2-only;
        // h1-only ALPN = no_application_protocol → raw tunnel → client
        // fingerprint reaches the edge (the challenge-loop regression).
        ALPNProtocols: ['h2', 'http/1.1'],
      });
    } catch { fail('tlsserver'); return; }   // broken mint → raw tunnel, never a crash
    srv.on('tlsClientError', e => fail('tlsClient ' + (e && e.message)));
    srv.on('secureConnection', s => {
      clearTimeout(acceptT);
      s.yakHost = host.toLowerCase(); s.yakPort = port; s.yakAddrs = addrs;
      s.on('error', () => s.destroy());
      (s.alpnProtocol === 'h2' ? this._inner2 : this._inner1)
        .emit('connection', s);
    });
    srv.emit('connection', clientSock);
    // accept bound: a client that stalls mid-handshake pins the tunnel
    // forever — the browser request pends with no RES and no retry
    // (applepay.cdn-apple.com wedged 98s+ this way, 2026-12-13). 10s
    // without a negotiated connection → degrade to the raw tunnel.
    acceptT = setTimeout(() => fail('accept-timeout'), 10000);
    if (acceptT.unref) acceptT.unref();
    clientSock.once('error', e => fail('sock ' + (e && e.message)));
  }

  // ---- upstream: our TLS, our h2 ------------------------------------------

  // Dial upstream. yaktls path: CONNECT handshake consumes the status line
  // BEFORE the socket is handed to http2 — the response line is gate-shim
  // framing, not protocol bytes. alpnProtocol is transplanted so the
  // skip-learn check in 'connect' below keeps working.
  // Candidates walk in order — a dead first answer (unroutable v6 that
  // slipped the resolver filter, a blackholed v4) advances instead of
  // hanging the leg; same contract as the tunnel's _dialThru.
  async _upSock(addrs, port, host, alpn) {
    if (!this._utls) return null;
    const [sh, sp] = this._utls.split(':');
    let lastErr;
    for (const addr of addrs) {
      try {
        const sock = net.connect(+sp || 3093, sh || '127.0.0.1');
        sock.setTimeout(10000, () => sock.destroy(new Error('yaktls timeout')));
        await once(sock, 'connect');
        // Optional ALPN pin — the WS-upgrade leg must ride h1 upstream;
        // Chrome's hello would negotiate h2 and raw h1 bytes hang.
        sock.write(`CONNECT ${addr} ${port} ${host}${alpn ? ' ' + alpn : ''}\n`);
        const line = await new Promise((res, rej) => {
          const bufs = [];
          const onData = d => {
            bufs.push(d);
            const t = Buffer.concat(bufs);
            const i = t.indexOf(0x0a);
            if (i < 0) return;
            sock.pause(); sock.removeListener('data', onData);
            sock.removeListener('error', onErr);
            const rest = t.slice(i + 1);
            if (rest.length) sock.unshift(rest);
            res(t.slice(0, i).toString().trim());
          };
          const onErr = e => { sock.removeListener('data', onData); rej(e); };
          sock.on('data', onData); sock.once('error', onErr);
        });
        if (!line.startsWith('OK ')) {
          try { sock.destroy(); } catch {}
          throw new Error('yaktls: ' + line);
        }
        sock.setTimeout(0);
        sock.alpnProtocol = line.slice(3).trim() || 'none';
        sock.yakPreTLS = true;
        return sock;
      } catch (e) { lastErr = e; }
    }
    throw lastErr || new Error('yaktls: no candidates');
  }

  // TCP reachability probe for legs that can't walk candidates async —
  // http2's createConnection is synchronous, so the winner is picked
  // before it runs. A dead candidate costs ~RTT, not a hang.
  _firstReachable(addrs, port) {
    return new Promise(resolve => {
      let i = 0;
      const step = () => {
        if (i >= addrs.length) return resolve(null);
        const addr = addrs[i++];
        const s = net.connect(port, addr, () => { s.destroy(); resolve(addr); });
        s.setTimeout(5000, () => { s.destroy(); step(); });
        s.once('error', () => step());
      };
      step();
    });
  }

  async _session(host, port, addrs) {
    const key = host + ':' + port;
    let s = this._sess.get(key);
    if (s && !s.destroyed && !s.closed) return s;
    if (this._pend.has(key)) return this._pend.get(key);
    const mk = (async () => {
      // offloaded leg first; a dead shim degrades to the legacy ClientHello
      // rather than blackholing the host.
      const sock = (this._utls && this._utlsActive &&
          [...this._utlsHosts].some(h => host === h || host.endsWith('.' + h)))
        ? await this._upSock(addrs, port, host).catch(e => {
            log.warn('' + e.message + ' — legacy TLS for ' + host);
            return null;
          })
        : null;
      // createConnection is synchronous — it can't walk candidates. Probe
      // TCP reachability up front; a dead first answer would otherwise
      // stall this session behind the kernel's retry patience.
      const legacyAddr = sock ? null
        : (await this._firstReachable(addrs, port)) || addrs[0];
      s = http2.connect(`https://${host}:${port}`, {
      // Chrome-shaped h2 SETTINGS — the frame itself is a fingerprint.
      // ENABLE_PUSH intentionally absent: Chrome stopped sending setting 2
      // when push support was removed (~v106) — a modern ClientHello
      // carrying a pre-106 frame is a stale-version tell.
      settings: {
        headerTableSize: 65536,
        maxConcurrentStreams: 1000,
        initialWindowSize: 6291456,
        maxHeaderListSize: 262144,
      },
      // connect to the CONNECT-time vetted addr — re-resolving here would
      // reopen the rebind window publicAddrs closed. ClientHello shaped to
      // a mainstream browser's form: cipher order, sigalgs, groups.
      createConnection: () => sock ? (() => {
        // already handshaked — satisfy http2's transport-expectation event.
        setImmediate(() => sock.emit('secureConnect'));
        return sock;
      })() : tls.connect({
        host: legacyAddr, port, servername: host, ALPNProtocols: ['h2'],
        minVersion: 'TLSv1.2',
        ciphers: 'TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384'
          + ':TLS_CHACHA20_POLY1305_SHA256'
          + ':ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256'
          + ':ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384'
          + ':ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305'
          + ':ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA'
          + ':AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA',
        sigalgs: 'ECDSA+SHA256:RSA-PSS+SHA256:RSA+SHA256'
          + ':ECDSA+SHA384:RSA-PSS+SHA384:RSA+SHA384'
          + ':RSA-PSS+SHA512:RSA+SHA512',
        ecdhCurve: 'X25519:P-256:P-384',
      }),
    });
    const drop = () => this._sess.delete(key);
    s.on('error', drop);
    s.on('goaway', drop);
    s.on('close', drop);
    s.on('connect', () => {
      // upstream answered our ClientHello without h2 — fingerprint-
      // gated (Microsoft login plane does this). MITM can only fail
      // closed here: learn the host so later CONNECTs take the raw
      // tunnel, then drop this dead session so nothing queues on it.
      const sock = s.socket;
      if (!sock) { drop(); try { s.destroy(); } catch {} return; }
      if (sock.alpnProtocol !== 'h2' && !s.destroyed) {
        this.skip.add(host);
        try { s.destroy(); } catch {}
        return;
      }
      // Chrome opens a ~15.7MB connection-level flow-control window — a
      // WINDOW_UPDATE increment of 15663105 right after SETTINGS — and
      // Node never emits one; its absence is a first-order akamai h2
      // fingerprint tell (`|00|` vs Chrome's `|15663105|`). Local window
      // is absolute: default 65535 + the Chrome increment.
      try { s.setLocalWindowSize(65535 + 15663105); } catch {}
    });
      return s;
    })();
    this._pend.set(key, mk);
    mk.then(v => { this._pend.delete(key); this._sess.set(key, v); },
            () => this._pend.delete(key));
    return mk;
  }

  async _relay(req, res) {
    // compat mode: h1 requests expose host/url; h2 requests expose
    // :authority/:path pseudo-headers — normalize both.
    const host = String(req.headers.host || req.headers[':authority'] || '')
      .split(':')[0];
    // a request naming a different Host than the CONNECT target never got
    // SSRF-vetted — refuse it rather than smuggle it upstream.
    if (!host || host.toLowerCase() !== req.socket.yakHost)
      { res.writeHead(400); res.end(); return; }
    const port = req.socket.yakPort || 443;
    const dumpReq = this.dump && this.dump.split(',')
      .some(d => d && req.url.includes(d));
    if (dumpReq) {
      const hs = Object.entries(req.headers).map(([k, v]) => {
        const s = /authorization|cookie|canary|token/i.test(k);
        const vs = String(v);
        // super-properties/fingerprint aren't secrets — full value, and
        // decode super-props in-line so device fields are readable.
        if (k === 'x-super-properties') {
          let dec = vs;
          try { dec = Buffer.from(vs, 'base64').toString('utf8'); } catch {}
          return k + '=' + dec.slice(0, 600);
        }
        return k + '=' + (s ? '[' + vs.length + 'B]' : vs.slice(0, 120));
      }).join(' | ');
      let bodyN = 0, bodyB = [];
      req.on('data', c => { bodyN += c.length;
        if (Buffer.concat(bodyB).length < 4096) bodyB.push(c); });
      req.on('end', () => {
        // body shape only — credential values masked to lengths.
        let shape = '';
        try {
          const j = JSON.parse(Buffer.concat(bodyB).toString('utf8'));
          shape = ' {' + Object.entries(j).map(([k, v]) =>
            k + '=' + (typeof v === 'string' ? v.length + 'c' : JSON.stringify(v)))
            .join(',') + '}';
        } catch {}
        console.error('YMITM_REQ %s %s %s body=%dB%s :: %s',
          req.method, host, req.url.slice(0, 120), bodyN, shape, hs);
      });
    }
    // session bound: a dial that never settles (pending Promise stuck in
    // _pend, upstream blackhole) must not pin this request forever — fail
    // it at 15s so the client sees a terminal answer, not a silent void.
    const sess = await Promise.race([
      this._session(host, port, req.socket.yakAddrs || []),
      new Promise(r => setTimeout(() => r(null), 15000)),
    ]).catch(() => null);
    if (!sess) { try { res.writeHead(502); res.end(); } catch {} return; }
    // Chrome h2 pseudo-header order — :authority precedes :scheme/:path;
    // insertion order is what hits the wire (akamai h2 fingerprint element).
    const hdrs = { ':method': req.method,
      ':authority': host + (port === 443 ? '' : ':' + port),
      ':scheme': 'https', ':path': req.url };
    const fwd = [];
    for (const [k, v] of Object.entries(req.headers))
      if (!k.startsWith(':') && !DROP_REQ.has(k)) fwd.push([k, v]);
    fwd.sort((a, b) => (H_RANK[a[0]] ?? 150) - (H_RANK[b[0]] ?? 150));
    for (const [k, v] of fwd) hdrs[k] = v;
    // zombie-session self-healing: a cached h2 session can be alive in
    // the map but stalled half-dead (fastly GOAWAY races, silent TCP
    // failure) — repeated requests then return 0 bytes forever. Any
    // stream-level failure destroys the session so the next request
    // re-dials; browsers/curl retry naturally.
    // the session can die between cache-hit and request() — a throw here
    // must still answer the client (an unanswered res is a forever-hang)
    // and the dead session must leave the map or it re-poisons retries.
    let up;
    try { up = sess.request(hdrs); }
    catch {
      try { sess.destroy(); } catch {}
      this._sess.delete(host + ':' + port);
      try { res.writeHead(502); res.end(); } catch {}
      return;
    }
    up.on('error', () => {
      try { if (!sess.destroyed) sess.destroy(); } catch {}
      this._sess.delete(host + ':' + port);
    });
    // stall watchdog: a silent stall never errors — the stream just
    // stops feeding (edge rate-limit death, half-dead TCP). 12s without
    // a byte while the stream lives → destroy both so retry re-dials.
    let stallT = null;
    const armStall = () => {
      clearTimeout(stallT);
      stallT = setTimeout(() => {
        try { up.destroy(); } catch {}
        try { if (!sess.destroyed) sess.destroy(); } catch {}
        this._sess.delete(host + ':' + port);
        // kill the downstream too — up.destroy() only fires 'close', so
        // res would otherwise stay open and the client still hangs.
        try { res.destroy(); } catch {}
      }, 12000);
      if (stallT.unref) stallT.unref();
    };
    armStall();
    up.on('data', armStall);
    up.on('close', () => clearTimeout(stallT));
    if (dumpReq) {
      let chunks = [], nch = 0;
      up.on('data', c => { nch++; if (Buffer.concat(chunks).length < 8192)
        chunks.push(c); });
      up.on('close', () => {
        let rb = Buffer.concat(chunks);
        console.error('YMITM_BODY %s %s nch=%d len=%d head=%s b64=%s',
          req.method, req.url.slice(0, 80), nch, rb.length,
          rb.subarray(0, 8).toString('hex'),
          rb.subarray(0, 3072).toString('base64'));
      });
    }
    up.on('response', h => {
      // 'response' can re-fire (1xx, trailers racing the error path) and a
      // second writeHead is an uncaught throw that takes the whole node down.
      if (res.destroyed || res.headersSent || res.writableEnded) return;
      const st = h[':status'];
      if (st >= 100 && st < 200) return;   // informational — h1 has no home for it
      if (dumpReq) {
        const rh2 = Object.entries(h).map(([k, v]) =>
          k + '=' + (/cookie|canary|token/i.test(k)
            ? '[' + String(v).length + 'B]' : String(v).slice(0, 120))
        ).join(' | ');
        console.error('YMITM_RES %d :: %s', st, rh2);
      }
      // redirect-loop learning: count 3xx on this host in a 30s window;
      // a runaway counter is the auth-loop signature — skip to raw tunnel.
      if (st >= 300 && st < 400 && h['location'] && !this._redirLearned.has(host)) {
        const now = Date.now();
        let r = this._redir.get(host);
        if (!r || now - r.t0 > 30000) r = { n: 0, t0: now };
        r.n++; this._redir.set(host, r);
        if (r.n >= 6) {
          this._redirLearned.add(host);
          this.skip.add(host);
          this._redir.delete(host);
          console.error('YMITM_AUTO_SKIP %s — %d redirects in <%ds, auth-loop signature, raw tunnel now',
            host, r.n, Math.round((now - r.t0) / 1000) + 1);
        }
      }
      try {
        const rh = {};
        for (const k in h) if (!k.startsWith(':') && !DROP_RES.has(k)) rh[k] = h[k];
        if (req.stream) {
          // h2 downstream bulk-write path — measured forensics 2026-12-01:
          // the h1 downstream leg streams full-speed through the identical
          // upstream session while h2 degrades 4-7x and worsens per stream.
          // Controlled WAN-emulated repro isolated it: connection-level
          // flow-control windows dominate h2 throughput (window/RTT), and
          // small per-frame writes serialize the pipeline further — clients
          // (curl/libsoup) open with small connection windows. The compat
          // response and even raw pipe() both feed nghttp2 sub-16KB writes.
          // Fix: respond on the raw stream and coalesce upstream frames
          // into 256KB writes so whatever window exists turns over at the
          // highest rate the client allows.
          if (!req.stream.headersSent) {
            const out = Object.assign({ ':status': st }, rh);
            req.stream.respond(out, { waitForTrailers: false });
          }
          if (!up.__rawCoalesced) {
            up.__rawCoalesced = true;
            up.unpipe(res);
            const target = req.stream;
            let bufs = [], blen = 0;
            const flush = () => {
              if (!blen) return;
              const big = Buffer.concat(bufs); bufs = []; blen = 0;
              try { target.write(big); } catch {}
            };
            up.on('data', c => {
              bufs.push(c); blen += c.length;
              if (blen >= 262144) flush();
            });
            up.on('end', () => { flush(); try { target.end(); } catch {} });
          }
        } else {
          res.writeHead(st, rh);
        }
      } catch (e) {
        try { appendFileSync(join(DIR, 'xfer.log'),
          'RESPERR ' + host + ' ' + (e && e.message) + '\n'); } catch {}
      }
    });
    up.on('error', () => { try { res.destroy(); } catch {} });
    res.on('error', () => { try { up.destroy(); } catch {} });
    // transfer telemetry — throughput per relayed response, so strangle
    // signatures are measured, not guessed. Logs only transfers >64KB or
    // slower than 50KB/s once past 16KB.
    let xBytes = 0; const xT0 = Date.now();
    const h2down = !!req.stream;
    up.on('data', c => { xBytes += c.length; });
    const xLog = (why) => {
      const dt = (Date.now() - xT0) / 1000;
      const rate = dt > 0 ? xBytes / dt : 0;
      if (xBytes < 16384) return;
      try {
        appendFileSync(join(DIR, 'xfer.log'),
          `XFER ${host} ${h2down ? 'h2' : 'h1'} bytes=${xBytes} dur=${dt.toFixed(1)} ` +
          `rate=${Math.round(rate / 1024)}KB/s ${why}\n`);
      } catch {}
    };
    up.on('close', () => xLog('close'));
    if (!req.stream) up.pipe(res);
    req.pipe(up);
  }

  // Mint-store garbage collection: every minted set must parse, the
  // crt/key pair must match, and the cert must be within validity —
  // anything broken is pruned whole (the gate re-mints on next visit).
  async _gcMint() {
    try {
      const mint = join(DIR, 'mint');
      const { readdirSync, unlinkSync, existsSync: ex } =
        await import('node:fs');
      if (!ex(mint)) return;
      let pruned = 0;
      for (const f of readdirSync(mint)) {
        const base = join(mint, f.replace(/\.(crt|key|csr|ext)$/, ''));
        if (f.endsWith('.crt')) {
          const cm = await sh(['x509', '-in', base + '.crt', '-noout', '-modulus']).catch(() => null);
          const km = ex(base + '.key')
            ? await sh(['rsa', '-in', base + '.key', '-noout', '-modulus']).catch(() => null) : null;
          const valid = cm && await sh(['x509', '-in', base + '.crt', '-checkend', '0', '-noout']).then(() => true).catch(() => false);
          if (!cm || !km || !cm.equals(km) || !valid) {
            for (const e of ['.crt', '.key', '.csr', '.ext'])
              try { unlinkSync(base + e); } catch {}
            pruned++;
          }
        } else if (!ex(base + '.crt')) {
          try { unlinkSync(join(mint, f)); } catch {}
          pruned++;
        }
      }
      if (pruned) console.error('YMITM_GC pruned=%d broken/orphaned mint sets', pruned);
    } catch {}
  }

  // per-host explainability — what is the gate doing to this host and why.
  explain(host) {
    host = String(host || '').toLowerCase();
    const skipped = [...this.skip].find(s => host === s || host.endsWith('.' + s));
    const certExists = existsSync(join(DIR, 'mint',
      host.replace(/[^a-z0-9.-]/gi, '_') + '.crt'));
    return {
      host,
      mitmEnabled: this.enabled !== false,
      mode: this.all ? 'all' : 'selective',
      decision: this.unskip.has(host) ? 'mitm (explicit unskip)'
        : skipped ? 'passthrough (skip: ' + skipped + ')'
        : (this.all || this.hosts.has(host)) ? 'mitm' : 'passthrough (not selected)',
      skipSource: this._redirLearned.has(host) ? 'redirect-loop-learned'
        : skipped ? 'configured/env' : null,
      mintedCert: certExists,
      redirectWindow: this._redir.get(host) || null,
      activeSessions: [...this._sess.keys()].filter(k => k.startsWith(host)).length,
    };
  }

  summary() {
    return { enabled: this.enabled, mode: this.all ? 'all' : [...this.hosts].join(','),
             utls: this._utls || false };
  }
}
