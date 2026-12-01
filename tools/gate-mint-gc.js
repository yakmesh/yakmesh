#!/usr/bin/env node
/**
 * gate-mint-gc — yakgate MITM cert store garbage collection.
 * Keeps only verified-functional current certs: every minted set
 * (.crt/.key/.csr/.ext) must parse, the crt+key pair must match, and the
 * cert must be within validity. Broken/incomplete/expired sets are pruned
 * whole — the gate re-mints on next visit, so pruning is always safe.
 * Usage: node tools/gate-mint-gc.js [--dry-run]
 */
import { readdirSync, unlinkSync, existsSync, statSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execSync } from 'node:child_process';

const DIR = join(dirname(fileURLToPath(import.meta.url)), '..', 'data', 'gate-mitm', 'mint');
const dry = process.argv.includes('--dry-run');
const run = (cmd) => { try { return execSync(cmd, { stdio: ['ignore','pipe','ignore'] }).toString(); } catch { return null; } };

let kept = 0, pruned = 0, reasons = {};
const note = (why) => { reasons[why] = (reasons[why] || 0) + 1; };
if (!existsSync(DIR)) { console.log('no mint dir — nothing to do'); process.exit(0); }

const crts = readdirSync(DIR).filter(f => f.endsWith('.crt'));
for (const f of crts) {
  const base = join(DIR, f.slice(0, -4));
  const crt = base + '.crt', key = base + '.key';
  let why = null;
  const cm = run(`openssl x509 -in "${crt}" -noout -modulus 2>/dev/null`);
  if (!cm) why = 'unparseable-crt';
  else if (!existsSync(key)) why = 'missing-key';
  else {
    const km = run(`openssl rsa -in "${key}" -noout -modulus 2>/dev/null`);
    if (!km) why = 'unparseable-key';
    else if (km !== cm) why = 'pair-mismatch';
    else if (!run(`openssl x509 -in "${crt}" -checkend 0 -noout`)) why = 'expired';
  }
  if (why) {
    note(why);
    if (!dry) for (const ext of ['.crt', '.key', '.csr', '.ext']) {
      try { unlinkSync(base + ext); } catch {}
    }
    pruned++;
  } else kept++;
}
// orphan files with no .crt (crashed mints)
for (const f of readdirSync(DIR)) {
  if (f.endsWith('.crt')) continue;
  const base = join(DIR, f.replace(/\.(key|csr|ext)$/, ''));
  if (!existsSync(base + '.crt')) {
    note('orphan-' + f.split('.').pop());
    if (!dry) { try { unlinkSync(join(DIR, f)); } catch {} }
    pruned++;
  }
}
console.log(`mint-gc: kept=${kept} pruned=${pruned}${dry ? ' (dry-run)' : ''}` +
  (pruned ? ' — ' + Object.entries(reasons).map(([k,v]) => `${k}:${v}`).join(' ') : ''));
