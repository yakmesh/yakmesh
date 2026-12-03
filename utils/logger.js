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
 * Yakmesh Structured Logger
 * 
 * A configurable logging utility with namespace support, log levels,
 * and optional colored output.
 * 
 * @module utils/logger
 */

// Log level constants
export const LOG_LEVELS = {
  ERROR: 0,
  WARN: 1,
  INFO: 2,
  DEBUG: 3,
  TRACE: 4,
};

// Reverse mapping for display
const LEVEL_NAMES = {
  0: 'ERROR',
  1: 'WARN',
  2: 'INFO',
  3: 'DEBUG',
  4: 'TRACE',
};

// Try to load chalk for colored output, fallback to no-op if unavailable
let chalk = null;
try {
  const chalkModule = await import('chalk');
  chalk = chalkModule.default;
} catch {
  // Chalk not available, use fallback
}

// Color functions with graceful fallback
const colors = {
  error: (s) => chalk?.red?.bold?.(s) ?? s,
  warn: (s) => chalk?.yellow?.(s) ?? s,
  info: (s) => chalk?.cyan?.(s) ?? s,
  debug: (s) => chalk?.gray?.(s) ?? s,
  trace: (s) => chalk?.dim?.(s) ?? s,
  timestamp: (s) => chalk?.gray?.(s) ?? s,
  namespace: (s) => chalk?.magenta?.(s) ?? s,
};

// Global log level - can be changed at runtime
let globalLevel = LOG_LEVELS.INFO;

// Anti log-flood — token bucket per (level, namespace). A hot gossip
// path (dedup, per-peer churn) can emit thousands of lines a second,
// which starves the event loop AND fills the disk. Past the cap, lines
// are counted and a single suppression summary is emitted per window —
// the signal survives, the flood doesn't.
const FLOOD_WINDOW_MS = 1000;
const FLOOD_MAX = (() => {
  const v = parseInt(process.env.YAKMESH_LOG_MAX_PER_SEC, 10);
  return Number.isInteger(v) && v > 0 ? v : 100;
})();
const _floodState = new Map(); // `${level}:${namespace}` -> {win, allowed, suppressed}

/** Returns true if this line may be emitted this window. */
function floodGate(level, namespace) {
  const now = Date.now();
  const key = `${level}:${namespace}`;
  let s = _floodState.get(key);
  if (!s || now - s.win >= FLOOD_WINDOW_MS) {
    if (s?.suppressed > 0) {
      // One summary line per window — bypasses the gate on purpose.
      console.log(`[${formatTimestamp()}] [${LEVEL_NAMES[level]}] [${namespace}] ` +
        `log flood: suppressed ${s.suppressed} line(s) in the last ${FLOOD_WINDOW_MS}ms`);
    }
    s = { win: now, allowed: 0, suppressed: 0 };
    _floodState.set(key, s);
  }
  if (s.allowed >= FLOOD_MAX) {
    s.suppressed++;
    return false;
  }
  s.allowed++;
  return true;
}

// Parse level from string
function parseLevel(level) {
  if (typeof level === 'number') return level;
  if (typeof level === 'string') {
    const upper = level.toUpperCase();
    if (upper in LOG_LEVELS) return LOG_LEVELS[upper];
  }
  return LOG_LEVELS.INFO;
}

// Initialize from environment
function initFromEnv() {
  const envLevel = process.env.YAKMESH_LOG_LEVEL;
  if (envLevel) {
    globalLevel = parseLevel(envLevel);
  }
}

// Check if we're in test mode (silent)
function isTestMode() {
  return process.env.NODE_ENV === 'test';
}

/**
 * Set the global log level at runtime
 * @param {string|number} level - Log level name or number
 */
export function setGlobalLevel(level) {
  globalLevel = parseLevel(level);
}

/**
 * Get the current global log level
 * @returns {number} Current log level
 */
export function getGlobalLevel() {
  return globalLevel;
}

/**
 * Format a timestamp for log output
 * @returns {string} ISO timestamp
 */
function formatTimestamp() {
  return new Date().toISOString();
}

/**
 * Format data object for log output
 * @param {any} data - Data to format
 * @returns {string} Formatted string
 */
function safeReplacer() {
  const seen = new WeakSet();
  return (key, value) => {
    if (typeof value === 'bigint') return value.toString();
    if (value instanceof Error) {
      return { name: value.name, error: value.message, stack: value.stack };
    }
    if (typeof value === 'object' && value !== null) {
      if (seen.has(value)) return '[circular]';
      seen.add(value);
    }
    return value;
  };
}
function formatData(data) {
  if (data === undefined || data === null) return '';
  if (typeof data === 'string') return data;
  if (data instanceof Error) {
    return JSON.stringify({ name: data.name, error: data.message, stack: data.stack });
  }
  try {
    return JSON.stringify(data, safeReplacer());
  } catch {
    try { return String(data); } catch { return '[unserializable data]'; }
  }
}
// Normalize call arguments against the contract (message, data).
// Windows-era callers wrote pino-style (object, string) inversions into
// this winston-style contract — the object stringifies to [object Object]
// in the message slot and the payload dies. (object, string) has no valid
// reading under the contract, so swapping is the author's only intent.
// Object-only calls render the object as the payload. Errors become
// first-class content instead of JSON's empty {}.
function normalizeArgs(message, data) {
  if (message instanceof Error) {
    const msg = `${message.name}: ${message.message}`;
    if (data === undefined) {
      return { message: msg, data: { stack: message.stack } };
    }
    return { message: msg, data };
  }
  if (typeof message === 'object' && message !== null) {
    if (typeof data === 'string') return { message: data, data: message };
    if (data === undefined) return { message: '', data: message };
  }
  return { message, data };
}

/**
 * Create a logger instance with a namespace
 * @param {string} namespace - Logger namespace (e.g., 'mesh:nakpak')
 * @returns {object} Logger instance with error, warn, info, debug, trace methods
 */
export function createLogger(namespace) {
  const log = (level, levelName, colorFn, message, data) => {
    // Silent in test mode
    if (isTestMode()) return;
    
    // Check log level
    if (level > globalLevel) return;

    // Rate limit — count and drop flood lines before formatting them.
    if (!floodGate(level, namespace)) return;
    
    ({ message, data } = normalizeArgs(message, data));
    if (typeof message !== 'string') message = formatData(message);
    const timestamp = formatTimestamp();
    const formattedData = formatData(data);
    
    const parts = [
      colors.timestamp(`[${timestamp}]`),
      colorFn(`[${levelName}]`),
      colors.namespace(`[${namespace}]`),
      message,
    ];
    
    if (formattedData) {
      parts.push(formattedData);
    }
    
    const output = parts.join(' ');
    
    // Use appropriate console method
    switch (level) {
      case LOG_LEVELS.ERROR:
        console.error(output);
        break;
      case LOG_LEVELS.WARN:
        console.warn(output);
        break;
      default:
        console.log(output);
    }
  };

  // Variadic: (message, data) is the contract, but 3+-arg calls used to
  // drop every trailing payload silently. Extras are preserved as an array.
  const collect = (message, rest) => {
    if (rest.length === 0) return [message, undefined];
    if (rest.length === 1) return [message, rest[0]];
    return [message, rest];
  };
  return {
    namespace,
    
    error(message, ...rest) {
      log(LOG_LEVELS.ERROR, 'ERROR', colors.error, ...collect(message, rest));
    },
    warn(message, ...rest) {
      log(LOG_LEVELS.WARN, 'WARN', colors.warn, ...collect(message, rest));
    },
    info(message, ...rest) {
      log(LOG_LEVELS.INFO, 'INFO', colors.info, ...collect(message, rest));
    },
    debug(message, ...rest) {
      log(LOG_LEVELS.DEBUG, 'DEBUG', colors.debug, ...collect(message, rest));
    },
    trace(message, ...rest) {
      log(LOG_LEVELS.TRACE, 'TRACE', colors.trace, ...collect(message, rest));
    },
    
    /**
     * Create a child logger with extended namespace
     * @param {string} childNamespace - Additional namespace segment
     * @returns {object} Child logger instance
     */
    child(childNamespace) {
      return createLogger(`${namespace}:${childNamespace}`);
    },
    
    /**
     * Check if a log level is enabled
     * @param {string|number} level - Level to check
     * @returns {boolean} True if level is enabled
     */
    isLevelEnabled(level) {
      return parseLevel(level) <= globalLevel;
    },
  };
}

// Initialize from environment on module load
initFromEnv();

// Export level constants for convenience
export const ERROR = LOG_LEVELS.ERROR;
export const WARN = LOG_LEVELS.WARN;
export const INFO = LOG_LEVELS.INFO;
export const DEBUG = LOG_LEVELS.DEBUG;
export const TRACE = LOG_LEVELS.TRACE;

// Default export for convenience
export default { createLogger, setGlobalLevel, getGlobalLevel, LOG_LEVELS };
