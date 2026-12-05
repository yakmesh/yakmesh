/**
 * codebase-scan.js — THE canonical answer to "what is codebase?"
 *
 * Single source of truth for the file-classification rules that decide
 * which files on disk are part of the hashed codebase and which are not.
 * The network fingerprint IS the hash of exactly this set — if two
 * consumers of these rules ever disagree, nodes silently fork onto
 * different networks, or the upgrade engine quarantines files the oracle
 * never hashed (tree-generation.json, eaten on every overlay until
 * v3.5.20, and ecosystem.config.json — per-host deployment config).
 *
 * CONSUMERS — all three must use this module, never a local copy:
 *   1. oracle/validation-oracle-hardened.js — runtime fingerprint scan
 *   2. utils/in-place-upgrade.js — post-overlay leftover quarantine
 *   3. deploy-packages/generate-manifest.js — build-time manifest walk
 *
 * RULE SEMANTICS (mirror the oracle walk exactly):
 *   - SCAN_EXCLUDE_DIRS: directory names never entered, anywhere in the tree
 *   - data-… and data_… prefixed dirs: runtime state dirs, never entered
 *   - SCAN_EXCLUDE_FILES: filenames never codebase wherever they appear
 *   - .test./.spec. suffixes: test files, never codebase
 *   - SCAN_EXCLUDE_PREFIXES at ROOT LEVEL ONLY: dev/test/audit scripts.
 *     Inside hashed dirs every file is runtime code — mesh/audit-duty.js
 *     must stay in the hash or deployed trees silently diverge from source.
 *   - SOURCE_EXTENSIONS: the only extensions considered codebase at all
 *
 * When the design gains a new runtime artifact, classify it HERE — once.
 *
 * @module oracle/codebase-scan
 */

import { readdirSync } from 'node:fs';
import { join, relative } from 'node:path';

/** Directory names never entered, anywhere in the tree. */
export const SCAN_EXCLUDE_DIRS = Object.freeze([
  'node_modules',      // Dependencies (version-locked via package-lock.json)
  '.git',              // Git metadata
  '.github',           // CI/CD configs
  'data',              // Runtime data
  'database',          // User data
  'logs',              // Runtime logs
  'models',            // ONNX model binaries + manifest (not codebase logic)
  '.vscode',           // Editor config
  'coverage',          // Test coverage
  'dist',              // Build output
  'build',             // Build output
  'tests',             // Test suites — not runtime code
  'test-nodes',        // Test node configurations
  'deploy-packages',   // Build system output + scripts
  'deploy',            // Deploy configs (Caddyfile, systemd units)
  'scripts',           // Dev/build scripts
  'docs',              // Documentation
  'website',           // Marketing site
  'marketing',         // Marketing materials
  'announcements',     // Discord/Telegram/X announcements
  'assets',            // Static assets
  'types',             // TypeScript definitions
  'shortcuts',         // Shell shortcuts
  'memory-bank',       // AI context docs
  'yakbot',            // Separate bot package (own node_modules)
  'hostinger',         // Hostinger-specific configs
  'cli',               // CLI tool — not core runtime
  'dashboard',         // Web dashboard UI assets
  'templates',         // Template files
  'examples',          // Example files
  'archive',           // Legacy code archive — not runtime
  'data.windows-side', // Old Windows-side runtime data (test keys, caches)
  'CONFIDENTIAL',      // Internal research artifacts — never shipped
  'copilot-memories',  // AI agent notes
]);

/** File extensions that ARE part of the codebase. */
export const SOURCE_EXTENSIONS = Object.freeze([
  '.js', '.mjs', '.cjs',   // JavaScript
  '.json',                 // Config (package.json matters!)
  '.ts', '.tsx',           // TypeScript (if any)
]);

/** Filenames never codebase wherever they appear. */
export const SCAN_EXCLUDE_FILES = Object.freeze([
  'package-lock.json',     // Too volatile, deps locked by package.json
  '.env',                  // Environment-specific
  '.env.local',
  'vitest.config.js',      // Test runner config
  'knowledge-base.js',     // Dev knowledge base
  'ecosystem.config.json', // Per-host pm2 env — deployment config, not codebase
  'update-docs-nav.cjs',   // Dev script
  'convert-tests.cjs',     // Dev utility
  'tree-generation.json',  // Runtime mutation marker — per-machine state, never codebase
]);

/** Dev/test/audit filename prefixes — excluded at ROOT LEVEL ONLY. */
export const SCAN_EXCLUDE_PREFIXES = Object.freeze([
  'test-',
  'audit-',
  'verify-',
]);

/**
 * Walk a tree and yield every file the codebase hash covers, as
 * { abs, rel } with rel forward-slash normalized (Windows and Linux
 * must produce identical relative paths or the fingerprint fragments).
 * Traversal order follows readdirSync per directory — deterministic for
 * a fixed tree on a fixed host, identical across consumers.
 *
 * @param {string} dir — directory to walk
 * @param {string} [baseDir] — root the rel paths are computed against
 * @yields {{abs: string, rel: string}}
 */
export function* walkCodebaseFiles(dir, baseDir = dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const fullPath = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (SCAN_EXCLUDE_DIRS.includes(entry.name)) continue;
      // Skip all data-* directories (test data, runtime state)
      if (entry.name.startsWith('data-') || entry.name.startsWith('data_')) continue;
      yield* walkCodebaseFiles(fullPath, baseDir);
    } else if (entry.isFile()) {
      if (SCAN_EXCLUDE_FILES.includes(entry.name)) continue;
      if (/\.(test|spec)\.(js|mjs|cjs)$/.test(entry.name)) continue;
      // Dev/test/audit prefixes — ROOT-LEVEL ONLY (see module header).
      if (dir === baseDir && SCAN_EXCLUDE_PREFIXES.some(p => entry.name.startsWith(p))) continue;
      const ext = entry.name.slice(entry.name.lastIndexOf('.'));
      if (!SOURCE_EXTENSIONS.includes(ext)) continue;
      yield { abs: fullPath, rel: relative(baseDir, fullPath).replace(/\\/g, '/') };
    }
  }
}
