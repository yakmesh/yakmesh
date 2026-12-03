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
 * as defined by the YAKMESH NETWORK ENGINE LICENSE AGREEMENT, v. 1.0.
 *
 * "The standard is binary. The reality is ternary. The resonance is 432."
 */
/**
 * Codebase Lock Module
 * 
 * Prevents source code modification during runtime by opening exclusive
 * file handles on all source files. This is a critical security measure
 * for the Code Proof Protocol.
 * 
 * On Windows: Creates sharing violations for write access
 * On Unix: Removes write permissions during runtime
 * 
 * v1.3.0 ENHANCEMENTS:
 * - File system watchdog for tampering detection
 * - Tampering attempt logging and alerting
 * - Identity key file protection (chmod 400)
 * - Secure data directory permissions
 * 
 * @module CodebaseLock
 * @version 1.3.0
 */

import { openSync, closeSync, readdirSync, statSync, chmodSync, watch, existsSync, readFileSync, writeFileSync, mkdirSync, unlinkSync } from 'fs';
import { join, extname, basename } from 'path';
import { fileURLToPath } from 'url';
import { dirname } from 'path';
import { createLogger } from '../utils/logger.js';
import { EventEmitter } from 'events';

const log = createLogger('oracle:codebase-lock');

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

// Directories to exclude (not source code)
const EXCLUDE_DIRS = new Set([
  'node_modules',
  '.git',
  'data',
  'database',
  'logs',
  '.vscode',
  'coverage',
  'dist',
  'build',
  'test-nodes',  // Test data
  // Local-only trees — present on some nodes, absent on others, never part
  // of the deployed codebase contract. Hashing them lets a stray research
  // or notes file silently fork the network fingerprint.
  'CONFIDENTIAL',
  'memory-bank',
  'data.windows-side',
]);

// File extensions to lock (source files)
const SOURCE_EXTENSIONS = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.json',
  '.ts',
  '.tsx',
]);

// Files to exclude even with valid extensions
const EXCLUDE_FILES = new Set([
  'package-lock.json',
  '.env',
  // Runtime mutation marker — written by the supervisor before every
  // legitimate swap/rollback; locking it would block the deployment itself.
  'tree-generation.json',
]);

// Identity/security files that need extra protection (chmod 400)
const CRITICAL_FILES = [
  'identity/node-key.json',
  'identity/private-key.pem',
  'data/node-identity.json',
];

// Persistent lock manifest — records original modes so a crashed/killed
// node's locks self-heal on the next start instead of leaving the tree
// permanently read-only. Lives under data/ (runtime state, never locked).
const LOCK_MANIFEST_REL = join('data', 'codebase-lock.json');

// Directories containing sensitive data
const SECURE_DIRS = [
  'identity',
  'data',
];

/**
 * TamperEvent - emitted when tampering is detected
 */
export class TamperEvent {
  constructor(type, path, details = {}) {
    this.type = type;  // 'modify' | 'delete' | 'create' | 'rename'
    this.path = path;
    this.details = details;
    this.timestamp = Date.now();
    this.isoTime = new Date().toISOString();
  }
}

/**
 * CodebaseLock - Runtime file locking for source code protection
 * Now with tampering detection watchdog
 */
export class CodebaseLock extends EventEmitter {
  #handles = [];
  #outlierExitArmed = false;
  #locked = false;
  #rootDir = null;
  #isWindows = process.platform === 'win32';
  #originalPermissions = new Map();
  #watchers = [];
  #tamperEvents = [];
  #watchdogActive = false;
  #watchdogStartedAt = 0;
  #suppressedEvents = 0;
  #burstWindowStart = 0;
  #burstCount = 0;

  constructor() {
    super();
    this.#rootDir = join(__dirname, '..');
  }

  /**
   * Lock all source files in the codebase
   * @returns {Object} Result with success status and file count
   */
  lock() {
    if (this.#locked) {
      return { success: true, fileCount: this.#handles.length, message: 'Already locked' };
    }

    // A .git working tree is source, not a sealed deployment — chmod-locking
    // it breaks editors and silently eats writes (ntfs3 + 555 = EACCES with
    // no obvious error surface). Packaged deployments ship without .git and
    // still lock as designed. YAKMESH_CODEBASE_LOCK=1 forces the lock on a
    // dev tree; =0 disables it anywhere.
    const envFlag = process.env.YAKMESH_CODEBASE_LOCK;
    const isDevTree = existsSync(join(this.#rootDir, '.git'));
    if (envFlag === '0' || (envFlag !== '1' && isDevTree)) {
      log.info('Codebase lock skipped — git working tree (YAKMESH_CODEBASE_LOCK=1 to force)');
      // Still heal stale locks left by a previous crashed run of this tree
      this.#recoverStaleLock();
      return { success: true, fileCount: 0, message: 'Skipped on dev tree', devTree: true };
    }

    // Heal stale locks from a previous crashed/killed run before re-locking
    this.#recoverStaleLock();

    try {
      const sourceFiles = this.#collectSourceFiles(this.#rootDir);

      for (const filePath of sourceFiles) {
        try {
          if (this.#isWindows) {
            // On Windows, open with read flag - creates sharing violation for write access
            const fd = openSync(filePath, 'r');
            this.#handles.push({ fd, path: filePath });
          } else {
            // On Unix, store original permissions and remove write
            const stats = statSync(filePath);
            const originalMode = stats.mode;
            this.#originalPermissions.set(filePath, originalMode);

            // Remove write permissions (keep read/execute)
            const newMode = originalMode & ~0o222;
            chmodSync(filePath, newMode);
            this.#handles.push({ path: filePath, originalMode });
          }
        } catch (e) {
          // If we can't lock a file, log but continue
          // Some files might already be locked or inaccessible
          log.warn('Could not lock file', { path: filePath, error: e.message });
        }
      }

      this.#locked = true;

      // Start watchdog for tampering detection
      this.#startWatchdog();

      // Protect critical identity files
      this.#protectCriticalFiles();

      // Persist the mode map so crash residue can be healed on next start
      this.#writeManifest();

      return {
        success: true,
        fileCount: this.#handles.length,
        message: `Locked ${this.#handles.length} source files`,
        watchdogActive: this.#watchdogActive,
      };
    } catch (e) {
      return {
        success: false,
        error: e.message,
        fileCount: 0,
      };
    }
  }

  /**
   * Unlock all source files
   * @returns {Object} Result with success status
   */
  unlock() {
    if (!this.#locked) {
      return { success: true, message: 'Not locked' };
    }

    let errors = [];

    for (const handle of this.#handles) {
      try {
        if (this.#isWindows && handle.fd !== undefined) {
          // Close file descriptor on Windows
          closeSync(handle.fd);
        } else if (handle.originalMode !== undefined) {
          // Restore original permissions on Unix
          chmodSync(handle.path, handle.originalMode);
        }
      } catch (e) {
        errors.push(`${handle.path}: ${e.message}`);
      }
    }

    this.#handles = [];
    this.#originalPermissions.clear();
    this.#locked = false;

    this.#deleteManifest();

    // Stop watchdog
    this.#stopWatchdog();

    return {
      success: errors.length === 0,
      errors: errors.length > 0 ? errors : undefined,
      message: 'Codebase unlocked',
    };
  }

  /**
   * Check if codebase is currently locked
   * @returns {boolean}
   */
  isLocked() {
    return this.#locked;
  }

  /**
   * Check if watchdog is active
   * @returns {boolean}
   */
  isWatchdogActive() {
    return this.#watchdogActive;
  }

  /**
   * Get tampering events (if any)
   * @returns {TamperEvent[]}
   */
  getTamperEvents() {
    return [...this.#tamperEvents];
  }

  /**
   * Clear tampering events after review
   */
  clearTamperEvents() {
    this.#tamperEvents = [];
  }

  /**
   * Get count of locked files
   * @returns {number}
   */
  getLockedFileCount() {
    return this.#handles.length;
  }

  /**
   * Persist the locked-file mode map so a crashed/killed node's locks can
   * be healed by the next start. Manifest lives under data/ (runtime state,
   * outside the locked set).
   * @private
   */
  #writeManifest() {
    try {
      const manifestPath = join(this.#rootDir, LOCK_MANIFEST_REL);
      mkdirSync(dirname(manifestPath), { recursive: true });
      writeFileSync(manifestPath, JSON.stringify({
        pid: process.pid,
        rootDir: this.#rootDir,
        lockedAt: Date.now(),
        files: Object.fromEntries(this.#originalPermissions),
      }));
    } catch (e) {
      log.warn('Could not write lock manifest', { error: e.message });
    }
  }

  /**
   * Heal stale locks: if a manifest exists and its owning pid is dead,
   * restore every recorded mode and remove the manifest. If the pid is
   * alive another instance legitimately holds the lock — leave it alone.
   * @private
   */
  #recoverStaleLock() {
    const manifestPath = join(this.#rootDir, LOCK_MANIFEST_REL);
    if (!existsSync(manifestPath)) return;

    let manifest;
    try {
      manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
    } catch {
      try { unlinkSync(manifestPath); } catch { }
      return;
    }

    // Manifest from a different root (e.g. moved deployment) — drop it
    if (manifest.rootDir !== this.#rootDir) {
      try { unlinkSync(manifestPath); } catch { }
      return;
    }

    let pidAlive = false;
    try {
      process.kill(manifest.pid, 0);
      pidAlive = true;
    } catch { /* ESRCH = dead pid = stale lock */ }

    if (pidAlive) return;

    let restored = 0;
    for (const [filePath, mode] of Object.entries(manifest.files || {})) {
      try {
        chmodSync(filePath, mode);
        restored++;
      } catch { /* file may be gone after an update — skip */ }
    }
    try { unlinkSync(manifestPath); } catch { }

    if (restored > 0) {
      log.warn(`Healed stale codebase lock from dead pid ${manifest.pid} — ${restored} files restored`);
    }
  }

  /**
   * @private
   */
  #deleteManifest() {
    try { unlinkSync(join(this.#rootDir, LOCK_MANIFEST_REL)); } catch { }
  }

  /**
   * Collect all source files recursively
   * @private
   */
  #collectSourceFiles(dir, results = []) {
    try {
      const entries = readdirSync(dir, { withFileTypes: true });

      for (const entry of entries) {
        const fullPath = join(dir, entry.name);

        if (entry.isDirectory()) {
          // Skip excluded directories
          if (!EXCLUDE_DIRS.has(entry.name)) {
            this.#collectSourceFiles(fullPath, results);
          }
        } else if (entry.isFile()) {
          const ext = extname(entry.name).toLowerCase();

          // Include only source files, exclude specific files
          if (SOURCE_EXTENSIONS.has(ext) && !EXCLUDE_FILES.has(entry.name)) {
            results.push(fullPath);
          }
        }
      }
    } catch (e) {
      // Directory might not be readable
    }

    return results;
  }

  /**
   * Deployment-mutation coherence — the outlier enforcement.
   *
   * A mass mutation of the tree is exactly two things in this universe:
   * a legitimate deployment moving on (supervisor swap/rollback — always
   * preceded by a fresh tree-generation.json marker at the root), or an
   * attacker mass-overwriting source. The response diverges sharply:
   *
   *   marker present + fresh → the deployment has MOVED ON without this
   *   process. In-memory modules are the old generation; every second it
   *   keeps running it fractures the machine's dialect against its own
   *   upgraded siblings. The only coherent act is to bow out — systemd
   *   or the supervisor respawns the process onto the new tree. Exit 42,
   *   loud log, small delay so the mutation storm can settle and the
   *   log line actually flushes.
   *
   *   no marker → genuine tamper. The in-memory image is still the TRUE
   *   code — exiting hands the attacker a free DoS, and worse, a restart
   *   would boot the poisoned tree. Alarm semantics stay as they were:
   *   scream in the journal, keep running, never bless the disk.
   *
   * THREAT MODEL, honestly: the marker is not cryptographic proof. An
   * attacker with tree-write access can forge it — but that access already
   * permits far worse than influencing how a dying process exits. The
   * mass-mutation gate (>3 events in the burst window) means single-file
   * tamper plus a forged marker does NOT trigger the exit path. Boot-time
   * validation (manifest vs oracle selfHash) is the separate lane that
   * adjudicates what the NEXT generation may run; this mechanism only
   * governs how the CURRENT stale generation bows out.
   *
   * YAKMESH_OUTLIER_EXIT=0 disables the exit (alarm still fires) — a
   * debugging escape hatch, never a production posture.
   */
  #evaluateDeploymentMutation() {
    if (this.#outlierExitArmed) return;  // decide once, never re-fire
    try {
      const markerPath = join(this.#rootDir, 'tree-generation.json');
      if (!existsSync(markerPath)) return;
      const marker = JSON.parse(readFileSync(markerPath, 'utf8'));
      const ageMs = Date.now() - (marker.at || 0);
      if (ageMs < 0 || ageMs > 5 * 60 * 1000) return;  // stale markers bless nothing
      if (process.env.YAKMESH_OUTLIER_EXIT === '0') {
        log.error('⚠️ DEPLOYMENT MUTATION with exit disabled — stale generation still running', {
          direction: marker.direction, generation: marker.generation,
        });
        this.#outlierExitArmed = true;
        return;
      }
      this.#outlierExitArmed = true;
      log.error('🔁 DEPLOYMENT MUTATION — tree generation advanced without this process; bowing out', {
        direction: marker.direction,
        generation: marker.generation,
        at: marker.isoTime,
        exitIn: '2.5s',
      });
      setTimeout(() => {
        log.error('🔁 stale generation exiting (42) — supervisor/systemd respawns onto the new tree');
        process.exit(42);
      }, 2500).unref?.();
    } catch { /* a malformed marker proves nothing either way */ }
  }

  /**
   * Start file system watchdog for tampering detection
   * @private
   */
  #startWatchdog() {
    if (this.#watchdogActive) return;

    try {
      // Watch key directories for changes
      const dirsToWatch = ['server', 'oracle', 'security', 'mesh', 'identity', 'gossip'];

      for (const dirName of dirsToWatch) {
        const dirPath = join(this.#rootDir, dirName);
        if (!existsSync(dirPath)) continue;

        try {
          const watcher = watch(dirPath, { recursive: true }, (eventType, filename) => {
            if (!filename) return;

            // Only care about source files
            const ext = extname(filename).toLowerCase();
            if (!SOURCE_EXTENSIONS.has(ext)) return;

            const fullPath = join(dirPath, filename);

            // Metadata-only events (atime updates on reads — common over SMB
            // shares and at boot when the loader touches every module) must not
            // alarm. A real modification updates mtime to now; a touch leaves
            // mtime in the past. Deleted files still alert.
            try {
              const st = statSync(fullPath);
              if (st.mtimeMs < this.#watchdogStartedAt) {
                this.#suppressedEvents++;
                return;
              }
            } catch {
              // file vanished — fall through, rename/delete is a real event
            }

            const event = new TamperEvent(eventType, fullPath, {
              directory: dirName,
              filename,
            });

            this.#tamperEvents.push(event);

            // Emit event for external handlers
            this.emit('tamper', event);

            // Burst-collapse: beyond 3 real events in a 10s window, summarize
            // instead of flooding (a mass overwrite is one attack, not N).
            const now = Date.now();
            if (now - this.#burstWindowStart > 10_000) {
              this.#burstWindowStart = now;
              this.#burstCount = 0;
            }
            this.#burstCount++;
            if (this.#burstCount > 3) this.#evaluateDeploymentMutation();
            if (this.#burstCount > 3) {
              if (this.#burstCount === 4) {
                log.error('⚠️ TAMPERING BURST — further alerts suppressed for this window', {
                  directory: dirName,
                });
              }
              return;
            }

            // Log as critical security event
            log.error('⚠️ TAMPERING DETECTED', {
              type: eventType,
              file: filename,
              directory: dirName,
              timestamp: event.isoTime,
            });
          });

          this.#watchers.push(watcher);
        } catch (e) {
          log.warn('Could not watch directory', { dir: dirName, error: e.message });
        }
      }

      this.#watchdogStartedAt = Date.now();
      this.#watchdogActive = this.#watchers.length > 0;

      if (this.#watchdogActive) {
        log.info('Watchdog active', { directories: this.#watchers.length });
      }
    } catch (e) {
      log.warn('Watchdog failed to start', { error: e.message });
    }
  }

  /**
   * Stop file system watchdog
   * @private
   */
  #stopWatchdog() {
    for (const watcher of this.#watchers) {
      try {
        watcher.close();
      } catch (e) {
        // Ignore close errors
      }
    }
    this.#watchers = [];
    this.#watchdogActive = false;
  }

  /**
   * Protect critical identity and security files
   * Sets chmod 400 (read-only owner) on sensitive files
   * @private
   */
  #protectCriticalFiles() {
    if (this.#isWindows) {
      // Windows doesn't support Unix permissions in the same way
      // The file handle locking already provides protection
      return;
    }

    for (const relPath of CRITICAL_FILES) {
      const fullPath = join(this.#rootDir, relPath);

      if (!existsSync(fullPath)) continue;

      try {
        const stats = statSync(fullPath);

        // Store original permissions
        if (!this.#originalPermissions.has(fullPath)) {
          this.#originalPermissions.set(fullPath, stats.mode);
        }

        // Set to 0400 (read-only owner)
        chmodSync(fullPath, 0o400);

        log.info('Protected critical file', { path: relPath, mode: '0400' });
      } catch (e) {
        log.warn('Could not protect critical file', { path: relPath, error: e.message });
      }
    }

    // Secure data directories
    for (const dirName of SECURE_DIRS) {
      const dirPath = join(this.#rootDir, dirName);

      if (!existsSync(dirPath)) continue;

      try {
        // Set directory to 0700 (owner only)
        chmodSync(dirPath, 0o700);
        log.info('Secured directory', { path: dirName, mode: '0700' });
      } catch (e) {
        log.warn('Could not secure directory', { path: dirName, error: e.message });
      }
    }
  }
}

// Singleton instance
let codebaseLockInstance = null;

/**
 * Get the singleton CodebaseLock instance
 * @returns {CodebaseLock}
 */
export function getCodebaseLock() {
  if (!codebaseLockInstance) {
    codebaseLockInstance = new CodebaseLock();
  }
  return codebaseLockInstance;
}

/**
 * Lock the codebase (convenience function)
 * @returns {Object} Lock result
 */
export function lockCodebase() {
  return getCodebaseLock().lock();
}

/**
 * Unlock the codebase (convenience function)
 * @returns {Object} Unlock result
 */
export function unlockCodebase() {
  return getCodebaseLock().unlock();
}

/**
 * Set up automatic unlock on process exit
 */
export function setupUnlockOnExit() {
  const cleanup = () => {
    const lock = getCodebaseLock();
    if (lock.isLocked()) {
      log.info('Unlocking codebase on exit');
      lock.unlock();
    }
  };

  // Handle various exit signals
  process.on('exit', cleanup);
  process.on('SIGINT', () => { cleanup(); process.exit(0); });
  process.on('SIGTERM', () => { cleanup(); process.exit(0); });
  // Transient network errors that are safe to ignore in a P2P mesh node.
  // These bubble up as uncaught exceptions when TCP connections are reset
  // by remote peers, timeouts occur, or connections are refused — all
  // normal in a mesh network. Crashing on these kills the node needlessly.
  const TRANSIENT_NETWORK_ERRORS = new Set([
    'ECONNRESET', 'EPIPE', 'ECONNREFUSED', 'ETIMEDOUT',
    'ECONNABORTED', 'EHOSTUNREACH', 'ENETUNREACH', 'EAI_AGAIN',
  ]);

  process.on('uncaughtException', (err) => {
    // Check if this is a transient network error
    if (err.code && TRANSIENT_NETWORK_ERRORS.has(err.code)) {
      log.warn('Transient network error (non-fatal)', { code: err.code, error: err.message });
      return; // Do NOT exit — these are normal in P2P mesh operation
    }
    log.error('Uncaught exception', { error: err.message, stack: err.stack });
    cleanup();
    process.exit(1);
  });
}

/**
 * Subscribe to tampering events
 * @param {Function} handler - Called with TamperEvent on tampering
 * @returns {Function} Unsubscribe function
 */
export function onTamper(handler) {
  const lock = getCodebaseLock();
  lock.on('tamper', handler);
  return () => lock.off('tamper', handler);
}

/**
 * Get any tampering events that occurred
 * @returns {TamperEvent[]}
 */
export function getTamperEvents() {
  return getCodebaseLock().getTamperEvents();
}

export default CodebaseLock;
