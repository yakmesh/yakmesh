/**
 * In-place package upgrade engine — shared by:
 *   - scripts/yakmesh-run.js  (ACT self-update: peer-offered package staged
 *     to data/pending-update, applied at supervisor start)
 *   - cli/index.js `yakmesh upgrade` (manual upgrade: user points at a
 *     downloaded package and applies it in place)
 *
 * Semantics (both paths MUST stay identical):
 *   - Files in the package overlay the install root. EXCLUDE_DIRS are never
 *     touched — data/, node_modules/, .git/, models/ survive the upgrade,
 *     which is exactly what preserves identity + personal setup.
 *   - data/manifest.json is the exception: it is build metadata and must
 *     ride the update or the node boots into perpetual "upgrade detected".
 *   - Every overwritten file is backed up to data/rollback-<ts>; files the
 *     package ADDED are listed so rollback can remove them.
 *   - After the overlay, leftovers (files deleted between versions) are
 *     quarantined per the new manifest — the oracle hashes every source
 *     file into the network fingerprint, so a leftover .js silently forks
 *     the node onto a different network.
 */

import { existsSync, readFileSync, writeFileSync, rmSync, mkdirSync, copyFileSync, readdirSync, unlinkSync, renameSync, chmodSync, statSync, rmdirSync } from 'node:fs';
import { inflateRawSync } from 'node:zlib';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { join, dirname, relative } from 'node:path';
import { walkCodebaseFiles } from '../oracle/codebase-scan.js';

export const EXCLUDE_DIRS = new Set(['data', 'node_modules', '.git', 'models']);


/**
 * Minimal ZIP reader — central directory only (deflate + stored).
 * Yields {name, data} for each entry.
 */
export function* zipEntries(buf) {
  // End Of Central Directory record
  let eocd = -1;
  for (let i = buf.length - 22; i >= 0 && i >= buf.length - 66000; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error('not a zip file (no EOCD)');
  const count = buf.readUInt16LE(eocd + 10);
  let p = buf.readUInt32LE(eocd + 16);

  for (let i = 0; i < count; i++) {
    if (buf.readUInt32LE(p) !== 0x02014b50) throw new Error('bad central dir entry');
    const method = buf.readUInt16LE(p + 10);
    const compSize = buf.readUInt32LE(p + 20);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    const extAttrs = buf.readUInt32LE(p + 38);
    const localOff = buf.readUInt32LE(p + 42);
    const name = buf.subarray(p + 46, p + 46 + nameLen).toString('utf8');
    // Unix mode rides the high 16 bits of external attributes when the zip
    // was built on a unix host — executables must survive the overlay or
    // the pq-bridge spawns EACCES (v3.5.12→v3.5.16 field failure).
    const mode = (extAttrs >>> 16) & 0xffff;

    // Local header: name/extra lengths can differ — re-read them
    const lNameLen = buf.readUInt16LE(localOff + 26);
    const lExtraLen = buf.readUInt16LE(localOff + 28);
    const dataOff = localOff + 30 + lNameLen + lExtraLen;
    const comp = buf.subarray(dataOff, dataOff + compSize);

    let data;
    if (method === 0) data = Buffer.from(comp);
    else if (method === 8) data = inflateRawSync(comp);
    else throw new Error(`unsupported zip method ${method} for ${name}`);

    yield { name, data, mode: mode || undefined };
    p += 46 + nameLen + extraLen + commentLen;
  }
}

// ---------------------------------------------------------------
// Minimal ZIP writer — STORED entries only (no compression).
// Used to normalize .tgz uploads into the package.zip format the
// restart-time swap consumer expects.
// ---------------------------------------------------------------
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c;
  }
  return t;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

/**
 * Build a zip buffer from [{name, data}] entries (STORED — no compression).
 */
export function zipStore(entries) {
  const parts = [];
  const central = [];
  let offset = 0;
  for (const { name, data, mode } of entries) {
    const nameBuf = Buffer.from(name, 'utf8');
    const crc = crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);        // version needed
    local.writeUInt16LE(0x0800, 6);    // UTF-8 flag
    local.writeUInt16LE(0, 8);         // method: stored
    local.writeUInt16LE(0, 10);        // mod time
    local.writeUInt16LE(0, 12);        // mod date
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28);        // extra len
    parts.push(local, nameBuf, data);

    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(20, 4);           // version made by
    cd.writeUInt16LE(20, 6);           // version needed
    cd.writeUInt16LE(0x0800, 8);       // UTF-8 flag
    cd.writeUInt16LE(0, 10);           // method: stored
    cd.writeUInt16LE(0, 12);
    cd.writeUInt16LE(0, 14);
    cd.writeUInt32LE(crc, 16);
    cd.writeUInt32LE(data.length, 20);
    cd.writeUInt32LE(data.length, 24);
    cd.writeUInt16LE(nameBuf.length, 28);
    // Carry the unix mode in external attrs (high 16 bits) so executables
    // survive the tgz→zip normalization instead of dropping to 0644.
    if (mode) cd.writeUInt32LE(((mode & 0xffff) << 16) >>> 0, 38);
    cd.writeUInt32LE(offset, 42);      // local header offset
    central.push(Buffer.concat([cd, nameBuf]));
    offset += 30 + nameBuf.length + data.length;
  }
  const cdBuf = Buffer.concat(central);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...parts, cdBuf, eocd]);
}

export function* walk(dir, base = dir) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    const rel = relative(base, p).replace(/\\/g, '/');
    if (e.isDirectory()) {
      if (EXCLUDE_DIRS.has(rel.split('/')[0])) {
        // data/manifest.json is build metadata, not runtime state — it is
        // the ONE file under an excluded dir that must ride the walk.
        // Without it the CLI/tgz upgrade path silently dropped the new
        // manifest: quarantine then diffed against the STALE one and
        // removed live files (v3.5.12→v3.5.16 field failure), and the
        // node booted into perpetual "upgrade detected".
        if (rel === 'data') {
          const m = join(p, 'manifest.json');
          if (existsSync(m)) {
            yield { abs: m, rel: 'data/manifest.json' };
          }
        }
        continue;
      }
      yield* walk(p, base);
    } else {
      let mode;
      try { mode = statSync(p).mode & 0xffff; } catch { }
      yield { abs: p, rel, mode };
    }
  }
}

// Leftover quarantine — files deleted between versions must not survive
// the swap. The oracle hashes every source file on disk into the network
// fingerprint, so one leftover .js silently forks the node onto a
// different network (observed live: archive/security/tls-binding.js).
// The package's data/manifest.json declares the exact hashed set;
// matching disk to that set makes the fingerprint deterministic.
// Scan rules come from oracle/codebase-scan.js — THE canonical
// classification source. The mirrored copy here drifted for a year:
// it ate tree-generation.json on every overlay (killing the ACT
// phantom-guard's evidence chain) and would have eaten
// ecosystem.config.json — per-host deployment config — next.
export function* hashableFiles(dir, base = dir) {
  yield* walkCodebaseFiles(dir, base);
}

function quarantineLeftovers(root, dataDir, rollbackDir, log, writtenSet) {
  // Canonical hashed set: the new package's manifest file list.
  let canonical = null;
  try {
    const m = JSON.parse(readFileSync(join(dataDir, 'manifest.json'), 'utf8'));
    if (Array.isArray(m?.files)) {
      canonical = new Set(m.files.map(f => String(f).replace(/\\/g, '/')));
    }
  } catch { }
  if (!canonical) {
    log('no manifest file list — leftover quarantine skipped');
    return 0;
  }

  const qdir = join(dataDir, `update-quarantine-${Date.now()}`);
  const moved = [];
  for (const { abs, rel } of hashableFiles(root)) {
    if (canonical.has(rel)) continue;
    // Anything this overlay just wrote is definitionally part of the new
    // version — a stale or incomplete manifest must never be able to
    // quarantine files the package itself shipped (the v3.5.12→v3.5.16
    // failure mode: added files got quarantined, then rollback restored
    // them INTO the old tree, leaving permanent residue).
    if (writtenSet && writtenSet.has(rel)) continue;
    const dest = join(qdir, rel);
    mkdirSync(dirname(dest), { recursive: true });
    // FileGuardian may hold it read-only — unlock for the rename (Windows
    // refuses to move read-only files), but preserve the original mode:
    // the chmod rides the file into quarantine and rollback otherwise
    // restores a MODE-MUTATED tree, not the baseline.
    let origMode = null;
    try { origMode = statSync(abs).mode & 0o777; } catch { }
    try { chmodSync(abs, 0o644); } catch { }
    renameSync(abs, dest);
    if (origMode != null) { try { chmodSync(dest, origMode); } catch { } }
    moved.push(rel);
    log(`quarantined leftover ${rel}`);
  }
  // Record for rollback: a failed child restores quarantined files too.
  if (moved.length && rollbackDir && existsSync(rollbackDir)) {
    writeFileSync(join(rollbackDir, 'quarantined-files.json'),
      JSON.stringify({ qdir, files: moved }));
  }
  return moved.length;
}

/**
 * Apply an upgrade package in place.
 *
 * @param {Iterable<{name:string,data:Buffer}>} entries — package files
 *   ({name, data} pairs; zipEntries() output, or walked from an extracted dir)
 * @param {object} opts
 * @param {string} opts.root — install root being upgraded
 * @param {string} opts.dataDir — data dir (rollback + quarantine live here)
 * @param {(msg:string)=>void} [opts.log]
 * @returns {{overlaid:number, added:string[], quarantined:number,
 *            rollbackDir:string|null, hash:string|null}}
 */
export function applyUpgradePackage(entries, { root, dataDir, log = () => {} }) {
  const ts = Date.now();
  const rollbackDir = join(dataDir, `rollback-${ts}`);
  const added = [];
  const written = [];
  let overlaid = 0;
  let sha = null;

  // Vendored production deps (2026-12-07): packages now carry node_modules
  // so installs and upgrades complete OFFLINE — the npm-install dep sync
  // ETIMEDOUT'd in offline field testing. They must NOT ride the per-file
  // overlay (thousands of small writes + hundreds of MB of rollback copies).
  // Instead they extract to a staging dir in this same pass and swap as a
  // UNIT afterward — rename-based, zero-copy rollback.
  // Both live under dataDir, never at root: data/ is scan-excluded by the
  // canonical oracle rules, so a power-cut mid-swap or a reboot inside the
  // grace window can never leave dep .js files where the boot scan would
  // hash them into the network fingerprint (the quarantine-eats-rollback
  // failure class, caught by act-upgrade-regression [6]).
  const vendoredStaging = join(dataDir, `node_modules.vendored-${ts}`);
  const vendoredRollback = join(dataDir, `node_modules.rollback-${ts}`);
  let vendored = 0;

  for (const { name, data, mode } of entries) {
    const rel = name.replace(/\\/g, '/');
    const top = rel.split('/')[0];
    if (top === 'node_modules' && !rel.endsWith('/')) {
      const inner = rel.slice('node_modules/'.length);
      if (!inner) continue;
      const dest = join(vendoredStaging, inner);
      if (!dest.startsWith(vendoredStaging)) continue; // zip-slip guard
      mkdirSync(dirname(dest), { recursive: true });
      writeFileSync(dest, data);
      if (mode != null && (mode & 0o111)) { try { chmodSync(dest, 0o755); } catch { } }
      vendored++;
      continue;
    }
    // data/manifest.json is build metadata, not runtime state — it must ride
    // the update or the node boots into a perpetual "upgrade detected" state.
    const isManifest = rel === 'data/manifest.json';
    if ((EXCLUDE_DIRS.has(top) && !isManifest) || rel.endsWith('/')) continue;

    const dest = join(root, rel);
    if (!dest.startsWith(root)) continue; // zip-slip guard

    const existed = existsSync(dest);
    let oldMode = null;
    if (existed) {
      try { oldMode = statSync(dest).mode; } catch { }
      const rb = join(rollbackDir, rel);
      mkdirSync(dirname(rb), { recursive: true });
      copyFileSync(dest, rb);
    } else {
      added.push(rel);
    }
    mkdirSync(dirname(dest), { recursive: true });
    // FileGuardian re-baselines runtime files to read-only — unlock the
    // target before overwrite or the whole swap dies with EACCES.
    try { chmodSync(dest, 0o644); } catch { }
    writeFileSync(dest, data);
    // The 0644 unlock above strips the execute bit — without restoring it,
    // every overlaid binary (yakos-pq-bridge!) becomes unspawnable EACCES.
    // Restore from the file's own prior mode first, else the zip/tar entry
    // mode the packager declared.
    const hadX = oldMode != null && (oldMode & 0o111);
    const pkgX = mode != null && (mode & 0o111);
    if (hadX || pkgX) {
      try { chmodSync(dest, 0o755); } catch { }
    }
    written.push(rel);
    overlaid++;
  }

  // Track files the update ADDED so rollback can remove them — restoring
  // backups alone leaves new files behind and silently poisons the hash.
  if (added.length && existsSync(rollbackDir)) {
    writeFileSync(join(rollbackDir, 'added-files.json'), JSON.stringify(added));
  }

  // Vendored-deps unit swap — rename-based, pre-spawn, no node process
  // holds the tree. Failure at any step reverses what happened and falls
  // back to the npm dep-sync path: degraded, never bricked.
  let vendoredApplied = false;
  if (vendored > 0) {
    const nmDir = join(root, 'node_modules');
    try {
      const hadOld = existsSync(nmDir);
      if (hadOld) renameSync(nmDir, vendoredRollback);
      try {
        renameSync(vendoredStaging, nmDir);
      } catch (err) {
        if (hadOld) { try { renameSync(vendoredRollback, nmDir); } catch { } }
        throw err;
      }
      vendoredApplied = true;
      // Record for restoreRollback: the pre-upgrade tree rides a rename,
      // not data/rollback copies — hundreds of MB stay zero-copy. The
      // rollback dir is mkdir'd explicitly: it only exists lazily once a
      // file copy lands in it, and a pure-additive upgrade still needs
      // this record (same gap class as added-files.json, not inherited).
      mkdirSync(rollbackDir, { recursive: true });
      writeFileSync(join(rollbackDir, 'vendored-deps.json'), JSON.stringify({
        rollbackTree: hadOld ? vendoredRollback : null,
      }));
      log(`vendored dependencies applied as unit (${vendored} files) — offline-capable`);
    } catch (err) {
      try { rmSync(vendoredStaging, { recursive: true, force: true }); } catch { }
      log(`WARNING: vendored-deps swap failed (${err.message}) — falling back to npm dep sync`);
    }
  }

  const quarantined = quarantineLeftovers(root, dataDir, rollbackDir, log, new Set(written));
  return {
    overlaid,
    added,
    written,
    quarantined,
    vendoredDeps: vendoredApplied ? vendored : 0,
    rollbackDir: existsSync(rollbackDir) ? rollbackDir : null,
    hash: sha,
  };
}

/**
 * Restore a rollback directory produced by applyUpgradePackage.
 * Removes files the update added, un-quarantines leftovers, restores
 * overwritten files from backup.
 */
/**
 * Dependency sync after an overlay — when package.json/package-lock.json
 * rode the update, node_modules no longer matches the manifest and the
 * node crashes on missing imports (v3.5.12→v3.5.16: @noble/ciphers
 * absent post-upgrade). `npm install` is incremental (unlike `npm ci`,
 * which wipes node_modules first — a network failure mid-ci bricks the
 * node entirely). Best-effort: a offline node with compatible deps still
 * boots; the log line says exactly what happened either way.
 *
 * @returns {boolean} true when deps are in sync (or nothing changed)
 */
export function syncDepsAfterUpgrade(written, root, log = () => {}, vendoredDeps = 0) {
  // Vendored node_modules arrived with the package and was applied as a
  // unit — the tree is in sync by construction (npm ci at build time).
  // npm must NOT run: offline nodes have no registry, and the attempt
  // itself is the ETIMEDOUT failure class this machinery exists to end.
  if (vendoredDeps > 0) {
    log('vendored deps in sync by construction — npm sync skipped (offline-safe)');
    return true;
  }
  if (!written?.some(r => r === 'package.json' || r === 'package-lock.json')) return true;
  const hasLock = existsSync(join(root, 'package-lock.json'));
  const args = ['install', '--no-audit', '--no-fund'];
  if (!hasLock) args.push('--no-package-lock');
  log('package.json changed — syncing node_modules (npm install)…');
  try {
    execFileSync(process.platform === 'win32' ? 'npm.cmd' : 'npm', args, {
      cwd: root, stdio: ['ignore', 'pipe', 'pipe'], timeout: 300000,
    });
    log('node_modules in sync with the upgraded manifest');
    return true;
  } catch (err) {
    log(`WARNING: npm install failed (${err.message}) — node may miss new dependencies`);
    return false;
  }
}

// Remove directories left empty after file deletion, walking up toward
// (never into) root — added-file removal without this left husks like
// adapters/adapter-mlv-bible/content/ and public/js/ behind on rollback.
function pruneEmptyDirsUp(dir, root) {
  let d = dir;
  while (d.length > root.length && d.startsWith(root)) {
    try {
      if (readdirSync(d).length) return;
      rmdirSync(d);
    } catch { return; }
    d = dirname(d);
  }
}

export function restoreRollback(rollbackDir, root, log = console.error) {
  if (!rollbackDir || !existsSync(rollbackDir)) return;
  // Vendored-deps reversal FIRST — the tree swap is rename-based, so the
  // reversal is renames too: current aside, rollback tree back into place,
  // aside removed. Best-effort at every step; a partial reversal still
  // leaves the old tree recoverable on disk, never deleted silently.
  const vList = join(rollbackDir, 'vendored-deps.json');
  if (existsSync(vList)) {
    try {
      const { rollbackTree } = JSON.parse(readFileSync(vList, 'utf8'));
      const nmDir = join(root, 'node_modules');
      const aside = join(root, `node_modules.failed-${Date.now()}`);
      if (existsSync(nmDir)) renameSync(nmDir, aside);
      if (rollbackTree && existsSync(rollbackTree)) {
        renameSync(rollbackTree, nmDir);
        log('vendored deps rolled back to pre-upgrade tree');
      }
      if (existsSync(aside)) {
        try { rmSync(aside, { recursive: true, force: true }); } catch { }
      }
    } catch (err) {
      log(`WARNING: vendored-deps reversal failed (${err.message}) — inspect node_modules manually`);
    }
  }
  // Un-quarantine FIRST, delete added files SECOND: a file on both lists
  // (the stale-manifest failure class) must end up DELETED — reversing
  // this order restored such files into the old tree as permanent residue.
  const qList = join(rollbackDir, 'quarantined-files.json');
  if (existsSync(qList)) {
    try {
      const { qdir, files } = JSON.parse(readFileSync(qList, 'utf8'));
      for (const rel of files) {
        const src = join(qdir, rel);
        const dst = join(root, rel);
        if (dst.startsWith(root) && existsSync(src)) {
          mkdirSync(dirname(dst), { recursive: true });
          renameSync(src, dst);
        }
      }
    } catch { }
  }
  const addedList = join(rollbackDir, 'added-files.json');
  if (existsSync(addedList)) {
    try {
      for (const rel of JSON.parse(readFileSync(addedList, 'utf8'))) {
        const p = join(root, rel);
        if (p.startsWith(root) && existsSync(p)) {
          unlinkSync(p);
          pruneEmptyDirsUp(dirname(p), root);
        }
      }
    } catch { }
  }
  let restored = 0;
  for (const { abs, rel } of walk(rollbackDir)) {
    // Rollback metadata is bookkeeping, not payload — copying it into the
    // install root was itself one of the four post-rollback differences.
    if (rel === 'added-files.json' || rel === 'quarantined-files.json' || rel === 'vendored-deps.json') continue;
    copyFileSync(abs, join(root, rel));
    restored++;
  }
  log(`restored ${restored} files from rollback`);
}
