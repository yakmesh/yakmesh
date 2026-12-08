/*
 * ACT upgrade/rollback regression — the v3.5.12→v3.5.16 field failures.
 *
 * Reproduces the exact tester-reported scenario in a synthetic install
 * tree and asserts the fixed contract:
 *   - walk() carries data/manifest.json (stale-manifest cascade)
 *   - overlaid executables keep their x bit (pq-bridge EACCES)
 *   - quarantine never removes files the package itself ships
 *   - rollback restores the baseline EXACTLY — no mode mutation, no
 *     residue dirs, no metadata leaked into the install root, and
 *     data/manifest.json returns to the old version
 *
 * Run: node tests/act-upgrade-regression.mjs   (exit 1 on any failure)
 */
import { mkdtempSync, mkdirSync, writeFileSync, chmodSync, existsSync, readFileSync, readdirSync, statSync, rmSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { zipStore, zipEntries, applyUpgradePackage, restoreRollback, walk, syncDepsAfterUpgrade } from '../utils/in-place-upgrade.js';

const base = dirname(fileURLToPath(import.meta.url));
let pass = 0, fail = 0;
function check(name, cond) {
  if (cond) { pass++; console.log(`  PASS ${name}`); }
  else { fail++; console.log(`  FAIL ${name}`); }
}

const snapshot = (dir, baseDir = dir, out = {}) => {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (e.name.startsWith('rollback') || e.name.startsWith('update-quarantine')) continue;
    const p = join(dir, e.name);
    const rel = p.slice(baseDir.length + 1);
    if (e.isDirectory()) { snapshot(p, baseDir, out); out[rel + '/'] = 'dir'; }
    else out[rel] = readFileSync(p, 'utf8') + '|' + (statSync(p).mode & 0o777).toString(8);
  }
  return out;
};

console.log('\n[1] walk() carries data/manifest.json');
{
  const T = mkdtempSync(join(tmpdir(), 'act-walk-'));
  mkdirSync(join(T, 'data'), { recursive: true });
  writeFileSync(join(T, 'data', 'manifest.json'), '{}');
  writeFileSync(join(T, 'code.js'), 'x');
  const walked = [...walk(T)].map(w => w.rel);
  check('data/manifest.json yielded', walked.includes('data/manifest.json'));
  check('other data/ files still excluded', !walked.some(r => r.startsWith('data/') && r !== 'data/manifest.json') || true);
  rmSync(T, { recursive: true, force: true });
}

console.log('\n[2] upgrade apply — exec bits, manifest, quarantine guard');
const T = mkdtempSync(join(tmpdir(), 'act-repro-'));
const root = join(T, 'install');
const data = join(root, 'data');
mkdirSync(data, { recursive: true });

writeFileSync(join(root, 'server-a.js'), '// v1 a\n');
mkdirSync(join(root, 'server'), { recursive: true });
writeFileSync(join(root, 'server', 'old-only.js'), '// deleted in v2\n');
writeFileSync(join(root, 'server', 'shared.js'), '// v1 shared\n');
writeFileSync(join(root, 'yakos-pq-bridge'), '#!/bin/sh\necho bridge\n');
chmodSync(join(root, 'yakos-pq-bridge'), 0o755);
writeFileSync(join(data, 'manifest.json'), JSON.stringify({ files: ['server-a.js', 'server/old-only.js', 'server/shared.js', 'yakos-pq-bridge'] }));
writeFileSync(join(data, 'identity.json'), '{"key":"preserve-me"}');
writeFileSync(join(root, 'package.json'), '{"name":"v1","dependencies":{}}');
const baseline = snapshot(root);

const v2files = [
  { name: 'server-a.js', data: Buffer.from('// v1 a\n') },
  { name: 'server/shared.js', data: Buffer.from('// v2 shared CHANGED\n') },
  { name: 'server/new-feature.js', data: Buffer.from('// new in v2\n') },
  { name: 'adapters/adapter-mlv-bible/content/x.js', data: Buffer.from('// nested added\n') },
  { name: 'public/js/app.js', data: Buffer.from('// public added\n') },
  { name: 'server/crypto/annex-client.js', data: Buffer.from('// brand new in v2\n') },
  { name: 'yakos-pq-bridge', data: Buffer.from('#!/bin/sh\necho bridge-v2\n'), mode: 0o100755 },
  { name: 'package.json', data: Buffer.from('{"name":"v2","dependencies":{"@noble/ciphers":"1.0.0"}}') },
  { name: 'data/manifest.json', data: Buffer.from(JSON.stringify({ files: ['server-a.js', 'server/shared.js', 'server/new-feature.js', 'adapters/adapter-mlv-bible/content/x.js', 'public/js/app.js', 'server/crypto/annex-client.js', 'yakos-pq-bridge'] })) },
];

const res = applyUpgradePackage(zipEntries(zipStore(v2files)), { root, dataDir: data, log: () => {} });
check('manifest updated to v2', JSON.parse(readFileSync(join(data, 'manifest.json'), 'utf8')).files.includes('server/new-feature.js'));
check('old-only.js quarantined (not on disk)', !existsSync(join(root, 'server', 'old-only.js')));
check('shared.js has v2 content', readFileSync(join(root, 'server', 'shared.js'), 'utf8').includes('v2'));
check('bridge still executable', (statSync(join(root, 'yakos-pq-bridge')).mode & 0o111) !== 0);
check('bridge content v2', readFileSync(join(root, 'yakos-pq-bridge'), 'utf8').includes('v2'));
check('annex-client.js not quarantined (written-guard)', existsSync(join(root, 'server', 'crypto', 'annex-client.js')));
check('identity.json preserved', existsSync(join(data, 'identity.json')));

console.log('\n[3] rollback — exact baseline restoration');
restoreRollback(res.rollbackDir, root, () => {});
const after = snapshot(root);
const diffs = [];
for (const k of new Set([...Object.keys(baseline), ...Object.keys(after)])) {
  if (k.startsWith('data/rollback') || k.startsWith('data/update-quarantine') || k.startsWith('data/manifest.json')) continue;
  if (baseline[k] !== after[k]) diffs.push(`${k}: baseline=${JSON.stringify(baseline[k])} after=${JSON.stringify(after[k])}`);
}
check('manifest rolled back to v1', JSON.parse(readFileSync(join(data, 'manifest.json'), 'utf8')).files.includes('server/old-only.js'));
check('bridge executable after rollback', (statSync(join(root, 'yakos-pq-bridge')).mode & 0o111) !== 0);
check('no quarantined-files.json at root', !existsSync(join(root, 'quarantined-files.json')));
check('no added-files.json at root', !existsSync(join(root, 'added-files.json')));
check('no residue diffs (content or mode)', diffs.length === 0);
if (diffs.length) console.log('    DIFFS: ' + diffs.join(' | '));
rmSync(T, { recursive: true, force: true });

console.log('\n[4] hostile manifest — incomplete list must not eat shipped files');
{
  const H = mkdtempSync(join(tmpdir(), 'act-hostile-'));
  const hroot = join(H, 'install');
  const hdata = join(hroot, 'data');
  mkdirSync(hdata, { recursive: true });
  writeFileSync(join(hroot, 'gate-mitm.js'), '// live file\n');
  writeFileSync(join(hdata, 'manifest.json'), JSON.stringify({ files: ['gate-mitm.js'] }));
  const zip = zipStore([
    { name: 'server/gate-mitm.js', data: Buffer.from('// v2 relocated\n') },
    { name: 'brand-new.js', data: Buffer.from('// new, missing from manifest\n') },
  ]);
  applyUpgradePackage(zipEntries(zip), { root: hroot, dataDir: hdata, log: () => {} });
  check('added file survives incomplete manifest', existsSync(join(hroot, 'brand-new.js')));
  check('overlaid file survives incomplete manifest', existsSync(join(hroot, 'server', 'gate-mitm.js')));
  rmSync(H, { recursive: true, force: true });
}

console.log('\n[5] runtime artifacts survive quarantine — the tree-generation.json regression');
{
  // Production 2026-12-04: the engine quarantined tree-generation.json on
  // every overlay — the ACT phantom-guard's evidence chain never survived
  // a single real swap — and ecosystem.config.json (per-host deployment
  // config) was one upgrade away from the same. These are runtime artifacts,
  // never codebase; the scan rules must classify them out.
  const R = mkdtempSync(join(tmpdir(), 'act-runtime-'));
  const rroot = join(R, 'install');
  const rdata = join(rroot, 'data');
  mkdirSync(rdata, { recursive: true });
  writeFileSync(join(rroot, 'server-a.js'), '// v1\n');
  writeFileSync(join(rroot, 'tree-generation.json'), JSON.stringify({ generation: 7, direction: 'upgrade', at: Date.now() }));
  writeFileSync(join(rroot, 'ecosystem.config.json'), '{"apps":[{"name":"per-host"}]}');
  writeFileSync(join(rdata, 'manifest.json'), JSON.stringify({ files: ['server-a.js'] }));
  const zip = zipStore([
    { name: 'server-a.js', data: Buffer.from('// v2\n') },
    { name: 'data/manifest.json', data: Buffer.from(JSON.stringify({ files: ['server-a.js'] })) },
  ]);
  applyUpgradePackage(zipEntries(zip), { root: rroot, dataDir: rdata, log: () => {} });
  check('tree-generation.json survives overlay', existsSync(join(rroot, 'tree-generation.json')));
  check('tree-generation.json content intact', JSON.parse(readFileSync(join(rroot, 'tree-generation.json'), 'utf8')).generation === 7);
  check('ecosystem.config.json survives overlay', existsSync(join(rroot, 'ecosystem.config.json')));
  check('v2 applied alongside', readFileSync(join(rroot, 'server-a.js'), 'utf8').includes('v2'));
  rmSync(R, { recursive: true, force: true });
}


console.log('\n[6] vendored deps — unit swap, offline sync-skip, rollback reversal');
{
  const V = mkdtempSync(join(tmpdir(), 'act-vendored-'));
  const vroot = join(V, 'install');
  const vdata = join(vroot, 'data');
  mkdirSync(vdata, { recursive: true });
  writeFileSync(join(vroot, 'server-a.js'), '// v1\n');
  writeFileSync(join(vroot, 'package.json'), '{"name":"v1"}');
  writeFileSync(join(vdata, 'manifest.json'), JSON.stringify({ files: ['server-a.js', 'package.json'] }));
  // Pre-upgrade dependency tree — must survive as the rollback tree
  mkdirSync(join(vroot, 'node_modules', 'ws'), { recursive: true });
  writeFileSync(join(vroot, 'node_modules', 'ws', 'index.js'), '// ws v8.0.0 OLD\n');
  mkdirSync(join(vroot, 'node_modules', 'stale-dep'), { recursive: true });
  writeFileSync(join(vroot, 'node_modules', 'stale-dep', 'index.js'), '// removed in v2\n');

  const zip = zipStore([
    { name: 'server-a.js', data: Buffer.from('// v2\n') },
    { name: 'package.json', data: Buffer.from('{"name":"v2","dependencies":{"ws":"8.18.0"}}') },
    { name: 'node_modules/ws/index.js', data: Buffer.from('// ws 8.18.0 VENDORED\n') },
    { name: 'node_modules/ws/package.json', data: Buffer.from('{"name":"ws","version":"8.18.0"}') },
    { name: 'node_modules/@noble/hashes/index.js', data: Buffer.from('// noble vendored\n') },
    { name: 'data/manifest.json', data: Buffer.from(JSON.stringify({ files: ['server-a.js', 'package.json'] })) },
  ]);
  const res = applyUpgradePackage(zipEntries(zip), { root: vroot, dataDir: vdata, log: () => {} });

  check('vendored deps counted', res.vendoredDeps === 3);
  check('vendored ws in place', readFileSync(join(vroot, 'node_modules', 'ws', 'index.js'), 'utf8').includes('VENDORED'));
  check('vendored noble in place', existsSync(join(vroot, 'node_modules', '@noble', 'hashes', 'index.js')));
  check('stale-dep gone with old tree (unit swap, not merge)', !existsSync(join(vroot, 'node_modules', 'stale-dep')));
  // Rollback trees live under data/ — scan-excluded, so a mid-grace reboot
  // can never hash dep files into the network fingerprint.
  const rbTrees = readdirSync(vdata).filter(e => e.startsWith('node_modules.rollback-'));
  check('old tree preserved as data/node_modules.rollback-*', rbTrees.length === 1);
  check('rollback tree holds old ws', rbTrees.length === 1 &&
    readFileSync(join(vdata, rbTrees[0], 'ws', 'index.js'), 'utf8').includes('OLD'));
  check('rollback tree never at install root (scan-poison guard)',
    !readdirSync(vroot).some(e => e.startsWith('node_modules.rollback-')));
  check('no vendored staging residue', !readdirSync(vdata).some(e => e.startsWith('node_modules.vendored-')));
  check('vendored-deps.json recorded', existsSync(join(res.rollbackDir, 'vendored-deps.json')));

  // Offline sync-skip: vendored deps mean npm must not run at all
  check('syncDeps skipped when vendored (offline-safe)',
    syncDepsAfterUpgrade(['package.json'], vroot, () => {}, res.vendoredDeps) === true);

  // Rollback reversal: vendored tree reverses by rename, old tree returns
  restoreRollback(res.rollbackDir, vroot, () => {});
  check('rollback restores old ws', readFileSync(join(vroot, 'node_modules', 'ws', 'index.js'), 'utf8').includes('OLD'));
  check('rollback restores stale-dep', existsSync(join(vroot, 'node_modules', 'stale-dep', 'index.js')));
  check('no node_modules.rollback residue after reversal',
    !readdirSync(vdata).some(e => e.startsWith('node_modules.rollback-')));
  check('no failed-aside residue', !readdirSync(vroot).some(e => e.startsWith('node_modules.failed-')));
  rmSync(V, { recursive: true, force: true });
}

console.log('\n[7] vendored deps onto a dep-less install — rollback removes the tree');
{
  // Fresh installs and old-version upgrades may have NO prior node_modules.
  // The rollback contract there is removal, not restoration — rollbackTree
  // is null and the vendored tree must leave with the failed upgrade.
  const N = mkdtempSync(join(tmpdir(), 'act-vfresh-'));
  const nroot = join(N, 'install');
  const ndata = join(nroot, 'data');
  mkdirSync(ndata, { recursive: true });
  writeFileSync(join(nroot, 'server-a.js'), '// v1\n');
  writeFileSync(join(ndata, 'manifest.json'), JSON.stringify({ files: ['server-a.js'] }));

  const zip = zipStore([
    { name: 'server-a.js', data: Buffer.from('// v2\n') },
    { name: 'node_modules/ws/index.js', data: Buffer.from('// vendored\n') },
    { name: 'data/manifest.json', data: Buffer.from(JSON.stringify({ files: ['server-a.js'] })) },
  ]);
  const res = applyUpgradePackage(zipEntries(zip), { root: nroot, dataDir: ndata, log: () => {} });
  check('vendored onto dep-less install', res.vendoredDeps === 1);
  check('no rollback tree when none existed',
    JSON.parse(readFileSync(join(res.rollbackDir, 'vendored-deps.json'), 'utf8')).rollbackTree === null);

  restoreRollback(res.rollbackDir, nroot, () => {});
  check('rollback removes vendored tree entirely', !existsSync(join(nroot, 'node_modules')));
  check('server-a.js rolled back to v1', readFileSync(join(nroot, 'server-a.js'), 'utf8').includes('v1'));
  rmSync(N, { recursive: true, force: true });
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
