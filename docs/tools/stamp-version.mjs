#!/usr/bin/env node
// stamp-version.mjs — stamp doc-display version slots from package.json
//
// Pages display the current release ("v3.5.10 The Fortress Release is live!",
// theme badges, "(v3.5.10)" parentheticals) but those literals rot between
// releases. This converts each display mention into a live slot that
// docs.js fills from version.js at load:
//   vX.Y.Z            → <span data-docver>vN.N.N</span>
//   The X Release     → <span class="docver-name">name</span>  (banner only)
// plus regenerates docs/version.js: window.__YM_DOCVER = {v, name}.
//
// Re-runs are safe: slots refresh in place; historical mentions
// (version-history tables, changelog prose) are untouched.
//
// Codename resolution order:
//   1. annotated tag message for v<ver>   ("v3.5.13 — the clearance release")
//   2. release commit subject             ("release: v3.5.15 — <name>")
//   3. "" fallback
//
// Usage: node docs/tools/stamp-version.mjs [--dry]
// Wired into scripts/build-package.sh — runs on the working tree each release.

import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execSync } from 'node:child_process';

const DOCS = dirname(fileURLToPath(import.meta.url)) + '/..';
// The node repo lives as a sibling of the docs site tree (Yakmesh/yakmesh-node);
// package.json + git history there are the version/codename source of truth.
const REPO = join(DOCS, '..', '..', 'yakmesh-node');
const DRY = process.argv.includes('--dry');

const VER = JSON.parse(readFileSync(join(REPO, 'package.json'), 'utf8')).version;
const NEWV = `v${VER}`;

// Pages whose vX.Y.Z mentions are historical records, never display slots.
const EXEMPT = new Set(['version-history.html', 'changelog.html', 'docs-bundle.html']);

const git = (args) => {
  try {
    return execSync(`git -C "${REPO}" ${args}`, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
  } catch { return ''; }
};

function releaseName() {
  // 1. annotated tag message — strip a leading "vX.Y.Z —"/"release:" prefix
  const tag = git(`for-each-ref "refs/tags/v${VER}" --format=%(contents)`);
  const tagName = tag.match(/—\s*(.+)$/m)?.[1] || tag.match(/^(?!release:|v?\d)/m)?.[0];
  if (tagName && !/^v?\d/.test(tagName)) return tagName.trim();
  // 2. release commit subject: "release: v3.5.15 — <name>"
  const subjects = git(`log --all --format=%s --grep=release:`).split('\n');
  for (const s of subjects) {
    const m = s.match(new RegExp(`release: v${VER.replace(/\./g, '\\.')}\\s*—\\s*(.+)$`));
    if (m) return m[1].trim();
  }
  return '';
}

const NAME = releaseName();

// Slot patterns. Each conv receives capture groups (the match arg is stripped
// by the wrapper below). Slot content is OWNED — a vN.N.N inside a slot is
// stale by definition, whatever the digits.
const SLOTS = [
  // <strong...>vX.Y.Z [The X Release]…</strong> — banner lead-in; wraps
  // the codename phrase too when it follows the version
  { re: /(<strong[^>]*>\s*)(?:<span[^>]*data-docver[^>]*>)?v?\d+\.\d+\.\d+(?:<\/span>)?(\s+[Tt]he\s+[^<.]*?[Rr]elease)?/g, conv: (pre, name) =>
      `${pre}<span data-docver>${NEWV}</span>` +
      (name ? ` <span class="docver-name">${NAME}</span>` : '') },
  // <span class="…badge…">vX.Y.Z</span> — version badges (not version-history)
  { re: /(<span[^>]*class="[^"]*badge[^"]*"[^>]*>\s*)v\d+\.\d+\.\d+/g, conv: (pre) =>
      `${pre}<span data-docver>${NEWV}</span>` },
  // "(vX.Y.Z)" parentheticals — "Protocol Stack (v3.5.10)"
  { re: /\(\s*v\d+\.\d+\.\d+\s*\)/g, conv: () => `(<span data-docver>${NEWV}</span>)` },
];

// refresh existing injected slots + plain-marked slots
const REFRESH = [
  { re: /(<span[^>]*data-docver[^>]*>)v\d+\.\d+\.\d+(<\/span>)/g, to: `$1${NEWV}$2` },
  { re: /(<span[^>]*class="[^"]*docver-name[^"]*"[^>]*>)[^<]*(<\/span>)/g, to: `$1${NAME}$2` },
];

const files = readdirSync(DOCS).filter(f => f.endsWith('.html') && !EXEMPT.has(f));
const report = { converted: 0, refreshed: 0, skipped: [] };

for (const f of files) {
  const path = join(DOCS, f);
  let html = readFileSync(path, 'utf8');
  const orig = html;

  for (const { re, conv } of SLOTS) {
    html = html.replace(re, (m, ...args) => {
      // wrapper strips match + trailing offset/string; conv sees groups only
      const groups = args.slice(0, -2);
      if (/<span[^>]*data-docver/.test(m) && m.includes(NEWV)) return m;
      report.converted++;
      return conv(...groups);
    });
  }
  for (const { re } of REFRESH) {
    html = html.replace(re, (m, pre, post) => {
      const val = re.source.includes('docver-name') ? NAME : NEWV;
      if (pre + val + post === m) return m;
      report.refreshed++;
      return pre + val + post;
    });
  }

  if (html !== orig && !DRY) writeFileSync(path, html);
  // leftover raw mentions = historical by definition — report, never touch
  const left = [...html.replace(/<[^>]+>/g, ' ').matchAll(/v\d+\.\d+\.\d+/g)].length;
  if (left) report.skipped.push(`${f} (${left})`);
}

if (!DRY) {
  writeFileSync(join(DOCS, 'version.js'),
    `// generated by docs/tools/stamp-version.mjs — do not hand-edit\n` +
    `window.__YM_DOCVER={v:${JSON.stringify(NEWV)},name:${JSON.stringify(NAME)}};\n`);
}

console.log(`${NEWV} "${NAME}": converted ${report.converted} slots, refreshed ${report.refreshed}` +
  (report.skipped.length ? `, leftover mentions in ${report.skipped.length} files (historical — untouched)` : ''));
if (DRY) console.log('  --dry: no files written' + (report.skipped.length ? `\n  leftovers: ${report.skipped.join(', ')}` : ''));
