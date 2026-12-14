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
 * Yakmesh Node Server
 * Main entry point for running a Yakmesh node
 * 
 * Now integrated with the Yakmesh Distributed Oracle for
 * self-verifying, deterministic consensus.
 * 
 * Security Hardening v1.2.0:
 * - Rate limiting on all endpoints
 * - Input validation on POST endpoints
 * - Hash obfuscation (iO-inspired) - oracle hash never exposed
 */

import '../utils/node-version-check.js'; // FIRST: fail loud on Node < 20.19 before deps evaluate
import express from 'express';
import rateLimit from 'express-rate-limit';
import crypto from 'node:crypto';
import readline from 'node:readline';
import { NetworkIdentity } from '../oracle/network-identity.js';
import { UpdateTransfer } from '../utils/update-transfer.js';
import { zipEntries, zipStore, walk as walkUpgradeFiles } from '../utils/in-place-upgrade.js';
import { existsSync, readFileSync, statSync, writeFileSync, appendFileSync, rmSync, mkdirSync, renameSync, readdirSync } from 'fs';
import { execFile } from 'child_process';
import { promisify } from 'util';
import { mkdir } from 'node:fs/promises';
import { join } from 'path';
import { networkInterfaces, tmpdir } from 'os';
import WebSocket, { WebSocketServer } from 'ws';
import { createLogger } from '../utils/logger.js';
import { portCandidates, rememberPort } from '../utils/ports.js';
const PKG_VERSION = JSON.parse(readFileSync(join(import.meta.dirname, '..', 'package.json'), 'utf8')).version;
import * as accel from '../utils/accel.js';
import { startPipeServer, getPipePath, upgradePipeAntiCheat, isPipeServerRunning } from '../utils/scheduler-pipe.js';
import * as prahari from '../security/prahari.js';
import { createTrailArtifact, createAttestationArtifact } from '../security/bato.js';
import { registerGPSJitterWithPrahari } from '../security/sources/gps-jitter.js';
import { registerMeshEntropyWithPrahari, wireCommitReveal } from '../security/prahari-mesh.js';
import { wireAguwaWithPrahari } from '../security/prahari-aguwa.js';

// Backward compat alias — all internal references now use 'prahari'
const steadywatch = prahari;

// Embedded Caddy web server for HTTPS/443 reverse proxy
import { YakmeshWebServer } from '../webserver/index.js';

const log = createLogger('server:main');
const peerTag = (id) => id?.split('-pq-').pop() || id?.slice?.(-8) || String(id);
import { NodeIdentity } from '../identity/node-key.js';
import { computeServicePersistentId } from '../identity/machine-seed.js';
import { KeyResolver } from '../identity/key-resolver.js';
import { MeshNetwork } from '../mesh/network.js';
import { YakTun } from '../mesh/tun.js';
import { ReplicationEngine } from '../database/replication.js';
import { GossipProtocol } from '../gossip/protocol.js';
import { JHILKE_CONFIG } from '../mesh/jhilke.js';

// Content store for public delivery
import { ContentStore, createContentAPI } from '../content/index.js';

// Embedded documentation (hardcoded, hash-verified)
import { getDocsFile, serveDocsFile, getBundleInfo } from '../embedded-docs/index.js';

// Annex lives in mesh/network.js — single instance, no duplication
// ServerAnnexSession for client-facing WS (KOMM channel encryption)
import { ServerAnnexSession, ANNEX_HANDSHAKE_TYPE } from './crypto/annex.js';

// SHERPA - Secure Hidden Endpoint Resolution Path Architecture
import { SherpaDiscovery, createBeaconMiddleware } from '../mesh/sherpa-discovery.js';
import { sealBatch as bridgeSeal, openBatch as bridgeOpen, isSealedBox, mailboxHandle, MBOX_EPOCH_S, BRIDGE_NODE_ID, BRIDGE_KEM_PUB } from '../mesh/bridgebox.js';

// Oracle system imports
import {
  getOracle,
  CodeProofProtocol,
  ConsensusEngine,
  ContentState,
  GenesisNetworkV2,
  createGenesisNetworkV2,
  lockCodebase,
  unlockCodebase,
  setupUnlockOnExit,
  onTamper,
  getTamperEvents,
} from '../oracle/index.js';

// Time source imports
import {
  TimeSourceDetector,
  getTimeSourceDetector,
  createPhaseConfig,
  detectTimeSources,
} from '../oracle/time-source.js';
import { setTimeSourceConfig, getActiveConfig, getCurrentEpoch, getCanonicalEpoch, getCanonicalEpochStartTime, getEpochStartTime } from '../oracle/phase-epoch.js';
import { aguwa } from '../mesh/aguwa.js';
import { PulseSync, PULSE_CONFIG } from '../mesh/pulse-sync.js';
import { withContribution, contributionMeshState, setTimeTrustProvider, setProofProvider, createNpuProofProvider, setReceiptProvider, setJobProvider, setPersistentIdentityProvider } from '../mesh/contribution.js';
import { JobStore } from '../mesh/job-store.js';
import { signReceipt, verifyReceipt, receiptShapeError, MAX_RECEIPT_JSON_BYTES, MAX_RECEIPTS_PER_CLAIM } from '../mesh/work-receipt.js';
import { selfAssertClaim, buildEquivocationEvidence, buildBadSealEvidence,
         verifyAssertion, selfClaimRef, judgmentVerdictHash, VERDICT_MISMATCH,
         JUDGMENT_QUORUM, buildJudgmentEvidence,
         evidenceToSerdeJson } from '../mesh/epoch-assertion.js';
import { keystoreSign, keystorePublicInfo } from '../utils/avoth-bridge.js';
import * as mkc from '../utils/mkc.js';
import { ClaimLedger } from '../mesh/claim-ledger.js';
import { WitnessedTime, pulsePreimage } from '../oracle/witnessed-time.js';
import { AttestationGossip } from '../mesh/attestation-gossip.js';
import { wireEcho, expectedResult } from '../mesh/echo-challenge.js';
import * as yakosIntegrity from '../mesh/yakos-integrity.js';
import * as yakosNotes from '../mesh/yakos-notes.js';
import * as yakosJournal from '../mesh/yakos-journal.js';
import { EnvelopeController } from '../mesh/envelope-controller.js';
import { AuditDuty } from '../mesh/audit-duty.js';
import { ClaimDurability } from '../mesh/claim-durability.js';
import * as capabilityBands from '../mesh/capability-bands.js';

// v2.0 Security imports - NAMCHE and DOKO
import NamcheGateway, {
  DOKO_TYPES as NAMCHE_DOKO_TYPES,
  VERIFY_RESULT
} from '../security/namche-gateway.js';
import {
  DOKO_TYPES as DOKOTypes,
  DOKODocument,
  DOKOGenerator,
  DOKOValidator,
  DOKOStore
} from '../security/doko-identity.js';

// v2.5.0 Geographic Proof - Speed-of-Light Exclusion Zones
import {
  GeoProofService,
  LandmarkRegistry,
  GeographicProof,
  LIGHT_SPEED,
  GEO_PROOF_CONFIG,
  calculateMinDistance,
  haversineDistance,
} from '../security/geo-proof.js';

// Gate names for dashboard display
const GATE_NAMES = [
  'Structure Valid', 'Signature Valid', 'NodeID Match',
  'Temporal Valid', 'Network Match', 'Not Revoked', 'Domains OK'
];

// YAK:// Protocol Handler
import YakProtocolHandler, {
  createProtocolEndpoints,
  parseYakUrl,
  yakToHttp,
  httpToYak,
  PROTOCOL,
  BUILTIN_ROUTES
} from '../protocol/yak-protocol.js';

// ═══════════════════════════════════════════════════════════════════════════════
// KOMM STACK — Chat, Voice, Rooms, Access Control
// ═══════════════════════════════════════════════════════════════════════════════

// KATHA — Chat messaging (text, reactions, typing, threads, read receipts)
import { KathaHub, KATHA_CONFIG } from '../mesh/katha.js';

// VANI — WebRTC voice/video calling with mesh signaling
import { VaniHub, VANI_CONFIG, MEDIA_TYPE, CALL_STATE } from '../mesh/vani.js';

// YURT — Decentralized room directory and discovery
import { YurtHub, YURT_CONFIG } from '../mesh/yurt.js';

// GUMBA — Cryptographic access control (proofs, not keys)
import { GumbaHub, GUMBA_CONFIG } from '../mesh/gumba.js';

// KOMM API router and gossip wiring
import { createKommAPI, wireKommGossip } from './komm-api.js';

// PROFILE — Unified mesh-distributed user profiles
import { createProfileAPI, wireProfileGossip, ensureProfileTable } from './profile-api.js';

// TME — Temporal Mesh Encoding (time-based packet resilience)
import { createTmeAPI, wireTmeGossip } from './tme-api.js';
import { wireTmeTransport } from '../mesh/tme-transport.js';

// ═══════════════════════════════════════════════════════════════════════════════
// DARSHAN — Content Streaming (view, don't copy)
// ═══════════════════════════════════════════════════════════════════════════════
import { DarshanGateway, DARSHAN_CONFIG } from '../mesh/darshan.js';
import { createDarshanAPI, wireDarshanGossip } from './darshan-api.js';

// ═══════════════════════════════════════════════════════════════════════════════
// NAKPAK — Post-Quantum Onion Routing
// ═══════════════════════════════════════════════════════════════════════════════
import { NakpakRouter, NAKPAK_CONFIG } from '../mesh/nakpak-routing.js';

// ═══════════════════════════════════════════════════════════════════════════════
// SAKSHI — Observational Witness Consensus
// ═══════════════════════════════════════════════════════════════════════════════
import { NodeWitness, ObservationResult, BehaviorVelocityMonitor, BEHAVIOR_DIMENSION, VELOCITY_ALERT } from '../security/sakshi.js';

// KARMA Trust Model — SAKSHI observations feed into trust assessment
import { KarmaTrustModel, KarmaLevel } from '../security/hybrid-trust.js';

// SANGHA — Unified Component Attestation (collective security)
import { getSangha, joinSangha, SANGHA_COMPONENT } from '../security/sangha.js';

// KHATA Trust — v2.4 networked trust tier (accumulate-only wiring)
import { KhataTrustIntegration, KHATA_TRUST_MESSAGE } from '../security/khata-trust-integration.js';
import { MeshRevocation, AttestationAccountability, REVOCATION_REASONS } from '../security/mesh-revocation.js';
import { DomainConsensusVerifier } from '../security/domain-consensus.js';
import { TrustTierRegistry, TIME_SOURCE } from '../security/trust-tier.js';
import { HardwareAttestation } from '../security/hardware-attestation.js';
import { StrikeRegistry } from '../security/strike-system.js';
import { DharmaModerator } from '../security/dharma-moderation.js';
import { DharmaStrikeBridge } from '../security/dharma-strike-bridge.js';
import { SybilGraphAnalyzer } from '../security/sybil-graph.js';
import { SiliconParityManager } from '../security/silicon-parity.js';

// FS Hardening — File integrity with SANGHA-FS integration
import { getFSHardening, PROTECTION_LEVEL } from '../security/fs-hardening.js';

// Memory Safety — Circulating canaries for memory integrity
import { getMemorySafety } from '../security/memory-safety.js';

// SERVER DIRECTORY — C2C Lighthouse (server browser via gossip heartbeats)
import ServerDirectory from '../mesh/server-directory.js';
import { SevaMeshHandler, SEVA_CONFIG } from '../mesh/seva.js';
import * as avothBridge from '../utils/avoth-bridge.js';

// Temporal Signing — GPS-bound code signatures with auto-expiry
import { getTemporalSigner, TemporalSignature } from '../security/temporal-signing.js';

// KARMA Rate Limiter — KARMA-adaptive rate limiting with input validation
import { getKarmaRateLimiter, KARMA_TIERS, SIZE_LIMITS } from '../security/karma-rate-limiter.js';

// Secure Config — Oracle-attested configuration management
import { getSecureConfig, PROFILE_LEVEL, SECURE_DEFAULTS } from '../security/secure-config.js';

// TRIBHUJ — Balanced ternary for KARMA trit mapping
import { POSITIVE, NEUTRAL, NEGATIVE, TritState } from '../oracle/tribhuj.js';

// ═══════════════════════════════════════════════════════════════════════════════
// TERNARY HARMONIZATION — SST × YPC-27 × 162T × ML
// ═══════════════════════════════════════════════════════════════════════════════

// YPC27_SST — SST seed rotation for YPC-27 checksums
import { YPC27_SST } from '../oracle/ypc27.js';

// Batch checksum verification (GPU-accelerated)
import { batchChecksumVerifier, BatchChecksumVerifier } from '../oracle/packet-checksum.js';

// Ternary ML — quantized inference & trust classification
import { TernaryInferenceAdapter } from '../oracle/ternary-ml.js';

// 162T — Hierarchical ternary mesh addressing
import { TritAddress, TernaryRoutingTable, hexIdToAddress, persistentIdToAddress, TierName } from '../oracle/ternary-routing.js';
import { TribhujMirror } from '../oracle/tribhuj-npu.js';

// Time API — HTTP bridge to MA-902 GPS time server (serves on port 3099)
import { startTimeApi, stopTimeApi } from '../oracle/time-api.js';

// Helper: Format uptime in human-readable format
function formatUptime(seconds) {
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  const secs = seconds % 60;

  if (days > 0) return `${days}d ${hours}h ${mins}m`;
  if (hours > 0) return `${hours}h ${mins}m ${secs}s`;
  if (mins > 0) return `${mins}m ${secs}s`;
  return `${secs}s`;
}

// Optional adapter integration (loaded dynamically if enabled)
let ActiveAdapter = null;

// Read canonical ports from config/ports.json (single source of truth).
// On YakOS the host registry ~/.config/yakos/ports.json outranks it —
// ports there are CLAIMED, not hardcoded, and verifyd enforces the
// declaration. Absent or incomplete registry entries abstain gracefully
// to the node config (Windows/macOS/generic-Linux carry no registry).
let _defaultPorts = { httpPort: 3080, wsPort: 9080 };
try {
  _defaultPorts = JSON.parse(readFileSync(join(import.meta.dirname || '.', '..', 'config', 'ports.json'), 'utf8'));
} catch { /* use hardcoded fallback */ }
try {
  const _yakRegistry = JSON.parse(readFileSync(join(process.env.HOME || '', '.config', 'yakos', 'ports.json'), 'utf8'));
  const _rp = _yakRegistry?.ports || {};
  if (Number.isInteger(_rp['yakmesh-http'])) _defaultPorts.httpPort = _rp['yakmesh-http'];
  if (Number.isInteger(_rp['yakmesh-ws'])) _defaultPorts.wsPort = _rp['yakmesh-ws'];
} catch { /* no YakOS registry — generic host, node config governs */ }

// Default config
const DEFAULT_CONFIG = {
  node: {
    name: 'Yakmesh Node',
    region: 'local',
  },
  network: {
    httpPort: _defaultPorts.httpPort,
    wsPort: _defaultPorts.wsPort,
  },
  bootstrap: [],
  database: {
    path: './data/yakmesh.db',
    replication: {
      enabled: true,
      syncInterval: 5000,
    },
  },
  seva: {
    enabled: true,
    maxConcurrent: 10,
  },
};

/**
 * Load configuration.
 * 
 * SECURITY: Config MUST be loaded from the codebase-local yakmesh.config.js.
 * The Validation Oracle hashes ALL .js files — config included — so any node
 * loading a different config file would compute a different genesis hash and
 * be rejected by the mesh.  Never allow runtime config file injection.
 * 
 * Resolution order:
 *   1. CLI argument: --config <path>  (for production deployments)
 *   2. Default: ./yakmesh.config.js   (byte-identical on every node)
 * 
 * Runtime overrides via env vars (applied AFTER config load, never touch files):
 *   YAKMESH_HTTP_PORT   — override network.httpPort
 *   YAKMESH_WS_PORT     — override network.wsPort
 *   YAKMESH_DATA_DIR    — override database.path directory
 *   YAKMESH_BOOTSTRAP   — override bootstrap peer list (comma-separated ws:// URLs)
 *   YAKMESH_RELAY_PEERS  — auto-register with relay endpoints at startup (comma-separated https:// URLs)
 */
async function loadConfig() {
  // 1. Check for --config CLI argument (operator-controlled, not env-injectable)
  const configArgIndex = process.argv.findIndex(arg => arg === '--config' || arg === '-c');
  let configPath = './yakmesh.config.js';

  if (configArgIndex !== -1 && process.argv[configArgIndex + 1]) {
    configPath = process.argv[configArgIndex + 1];
    log.info(`📋 Config source: CLI --config ${configPath}`);
  }

  let config = { ...DEFAULT_CONFIG };

  // Load config from the resolved path
  if (existsSync(configPath)) {
    // Handle both absolute and relative paths
    const isAbsolute = configPath.startsWith('/') || /^[A-Z]:/i.test(configPath);
    const importPath = isAbsolute
      ? `file://${configPath.replace(/\\/g, '/')}`
      : `../${configPath.replace('./', '')}`;
    const { default: userConfig } = await import(importPath);
    config = { ...DEFAULT_CONFIG, ...userConfig };
  } else {
    log.warn(`⚠️ Config file not found: ${configPath} — using defaults`);
  }

  // Apply env var overrides (allows multi-node on same machine
  // WITHOUT modifying the config file — config MUST stay byte-identical
  // for oracle hash integrity)
  if (process.env.YAKMESH_HTTP_PORT) {
    config.network = { ...config.network, httpPort: parseInt(process.env.YAKMESH_HTTP_PORT, 10) };
  }
  if (process.env.YAKMESH_WS_PORT) {
    config.network = { ...config.network, wsPort: parseInt(process.env.YAKMESH_WS_PORT, 10) };
  }
  if (process.env.YAKMESH_DATA_DIR) {
    config.database = { ...config.database, path: `${process.env.YAKMESH_DATA_DIR}/yakmesh.db` };
  }
  if (process.env.YAKMESH_BOOTSTRAP) {
    // Comma-separated WS URLs, e.g. ws://localhost:9011,ws://localhost:9012
    config.bootstrap = process.env.YAKMESH_BOOTSTRAP
      .split(',')
      .map(s => s.trim())
      .filter(Boolean);
  }

  // SEVA shared-compute kill switch (enabled by default — set to 0/off to disable)
  if (process.env.YAKMESH_SEVA !== undefined) {
    const v = process.env.YAKMESH_SEVA.toLowerCase();
    config.seva = { ...config.seva, enabled: !(v === '0' || v === 'off' || v === 'false') };
  }

  if (process.env.YAKMESH_RELAY_PEERS) {
    // Comma-separated HTTPS relay URLs, e.g. https://yakmesh.dev/mesh/relay.php
    config.relayPeers = process.env.YAKMESH_RELAY_PEERS
      .split(',')
      .map(s => s.trim())
      .filter(Boolean);
  }

  // WAN rendezvous is core mesh function, not an option: with no explicit
  // relay list, default to the SHERPA seeds' relay bridges so any node can
  // reach the mesh without inbound ports. A node whose seed IS itself
  // (the seed host) skips the self-dial.
  if (!config.relayPeers?.length) {
    const selfHosts = new Set(
      [config.sherpa?.selfEndpoint, config.sherpa?.relayEndpoint]
        .filter(Boolean)
        .map(u => { try { return new URL(u).host; } catch { return null; } })
        .filter(Boolean));
    config.relayPeers = (config.sherpa?.seeds || [])
      .map(s => `${String(s).replace(/\/+$/, '')}/mesh/relay.php`)
      .filter(u => { try { return !selfHosts.has(new URL(u).host); } catch { return true; } });
  }

  // Caddy web server config (HTTPS/443 reverse proxy)
  // YAKMESH_DOMAIN=yakmesh.dev enables auto-HTTPS via Let's Encrypt
  // YAKMESH_ACME_EMAIL=admin@yakmesh.dev for cert notifications
  if (process.env.YAKMESH_DOMAIN) {
    config.caddy = {
      enabled: true,
      domain: process.env.YAKMESH_DOMAIN,
      autoHttps: true,
      acmeEmail: process.env.YAKMESH_ACME_EMAIL || null,
      nodeHttpPort: config.network?.httpPort || 3080,
      nodeWsPort: config.network?.wsPort || 9080,
    };
  }

  return config;
}

/**
 * Yakmesh Node
 */
export class YakmeshNode {
  constructor(config = {}) {
    this.config = { ...DEFAULT_CONFIG, ...config };
    this._bootedAt = Date.now();
    this.identity = null;
    this.mesh = null;
    this.replication = null;
    this.gossip = null;
    this.pulseSync = null;
    this.adapter = null;
    this.http = null;
    this.boundHttpPort = null;  // Actual bound port (may differ if fallback used)
    this.app = null;  // Store Express app for PeerQuanta endpoints

    // Oracle system
    this.oracle = null;
    this.codeProof = null;
    this.consensus = null;

    // Content store for public delivery
    this.contentStore = null;

    // Annex lives in mesh.annex — single instance managed by mesh layer

    // KOMM Stack — chat, voice, rooms, access control
    this.kathaHub = null;
    this.vaniHub = null;
    this.yurtHub = null;
    this.gumbaHub = null;

    // DARSHAN — content streaming
    this.darshanGateway = null;

    // NAKPAK — onion routing
    this.nakpakRouter = null;

    // SAKSHI — witness consensus
    this.sakshiWitness = null;
    this.velocityMonitor = null;

    // KARMA — trust model (fed by SAKSHI observations)
    this.karmaModel = null;

    // KOMM WebSocket (real-time KATHA/VANI)
    this.kommWss = null;

    // Time source detector
    this.timeSource = null;

    // Geographic proof service (v2.5.0)
    this.geoProofService = null;

    // iO Network Identity (hash obfuscation)
    this.genesisNetwork = null;

    // SANGHA — collective component attestation
    this.sangha = null;

    // FS Hardening — file integrity with SANGHA-FS
    this.fsHardening = null;

    // Memory Safety — circulating canaries
    this.memorySafety = null;

    // SERVER DIRECTORY — C2C Lighthouse (aggregated heartbeats)
    this.serverDirectory = null;

    // Temporal Signing — GPS-bound code signatures
    this.temporalSigner = null;

    // KARMA Rate Limiter — adaptive rate limiting
    this.rateLimiter = null;

    // Secure Config — oracle-attested configuration
    this.secureConfig = null;

    // Codebase lock status
    this.codebaseLocked = false;
  }

  async start() {
    log.info('\n🦬 Starting Yakmesh Node...\n');

    // Record start time for uptime tracking
    this._startTime = aguwa.now();

    // 0. LOCK THE CODEBASE - Prevent any modifications during runtime
    // This is critical for Code Proof Protocol security
    log.info('🔐 Securing codebase...');
    const lockResult = lockCodebase();
    if (lockResult.success && lockResult.devTree) {
      log.info('🔐 Codebase lock skipped — dev working tree (.git present)');
    } else if (lockResult.success) {
      this.codebaseLocked = true;
      setupUnlockOnExit();  // Ensure cleanup on process exit
      log.info(`✓ Codebase locked: ${lockResult.fileCount} source files protected`);

      // Subscribe to tampering events
      onTamper((event) => {
        log.error('🚨 SECURITY ALERT: Tampering detected!', {
          type: event.type,
          path: event.path,
          time: event.isoTime,
        });
        yakosNotes.notifySecurityAlert({
          kind: 'tamper',
          summary: `Codebase tampering detected: ${event.type || 'unknown event'}`,
          detail: event.path,
        }).catch(() => {});
        yakosJournal.jSecurity('tamper', `Codebase tampering detected: ${event.type || 'unknown event'}`, event.path);
        // Could broadcast to mesh here for visibility
      });

      if (lockResult.watchdogActive) {
        log.info('✓ Watchdog active: monitoring for tampering attempts');
      }
    } else {
      log.warn(`⚠️ Codebase lock failed: ${lockResult.error}`);
      log.warn('   Node will continue but source files are not protected');
    }

    // 0a. NOTE: hardware instance lock moved to step 2 — it keys on the
    // seed-derived persistentId, which requires identity init first.

    // 0b. Initialize ACCEL — hardware-accelerated crypto & inference
    // Probes CPU SIMD (AVX-512/VAES/SHA-NI), NVIDIA GPU (CUDA), AMD NPU (XDNA/DirectML)
    // Must happen before any crypto operations so native paths are available
    log.info('⚡ Initializing ACCEL (hardware acceleration)...');
    const accelResult = await accel.initialize();
    this._accel = accelResult;
    const caps = [];
    if (accel.HW.nativeSha3) caps.push('SHA3-native');
    if (accel.HW.avx512) caps.push('AVX-512');
    if (accel.HW.vaes) caps.push('VAES');
    if (accel.HW.shaNI) caps.push('SHA-NI');
    if (accel.HW.nvGpu) caps.push(`GPU:${accel.HW.nvGpuName}`);
    if (accel.HW.amdNpu) caps.push(`NPU:${accel.HW.amdNpuTops}TOPS`);
    if (accel.HW.nativePQ) caps.push(`PQ:${accel.HW.nativePQBackend}`);
    log.info(`✓ ACCEL: ${caps.length > 0 ? caps.join(' | ') : 'pure-JS fallback'}`);

    // 0b½. Load ONNX models — NPU/GPU-accelerated security inference
    // These models are used by EntropySentinel, SAKSHI, and KARMA subsystems.
    // If onnxruntime-node is not installed, loadModel silently returns false
    // and all subsystems fall back to CPU-only heuristic paths.
    const modelsDir = join(import.meta.dirname, '..', 'models');
    const ONNX_MODELS = [
      { name: 'entropy-sentinel', file: 'entropy-sentinel.onnx' },
      { name: 'sakshi-anomaly', file: 'sakshi-anomaly.onnx' },
      { name: 'karma-trust', file: 'karma-trust.onnx' },
    ];
    let modelsLoaded = 0;
    for (const { name, file } of ONNX_MODELS) {
      const modelPath = join(modelsDir, file);
      if (existsSync(modelPath)) {
        const ok = await accel.inference.loadModel(name, modelPath);
        if (ok) modelsLoaded++;
      }
    }
    if (modelsLoaded > 0) {
      log.info(`✓ ONNX models: ${modelsLoaded}/${ONNX_MODELS.length} loaded (${accel.inference._preferredProvider || 'CPU'})`);
    } else {
      log.info('○ ONNX models: none loaded (CPU heuristic fallback active)');
    }

    // 0b¾. Start Scheduler Pipe — cross-process compute coordination
    // Named pipe server lets c2c/yakai request routing advice from the
    // ComputeScheduler without HTTP overhead (~50μs vs ~2-8ms).
    try {
      const pipeResult = await startPipeServer({ accel, log });
      if (pipeResult.listening) {
        log.info(`✓ Scheduler pipe: ${pipeResult.path}`);
      } else {
        log.info('○ Scheduler pipe: not started (port in use or unavailable)');
      }
    } catch (err) {
      log.warn(`⚠️ Scheduler pipe failed: ${err.message} — c2c will use standalone mode`);
    }

    // 0c. Initialize PRAHARI v3 — Pure Sponge Entropy Engine
    // Two-source extractor: sponge_squeeze ⊕ CSPRNG → hybrid entropy.
    // Built-in sources: CPU interrupt jitter + CSPRNG. GPS jitter + mesh arrival register later.
    log.info('🛡️  Initializing PRAHARI v3 (sponge entropy)...');
    const prahariResult = await prahari.initialize({
      seedFile: this.config.prahari?.seedFile || this.config.steadywatch?.seedFile,
      inferenceEngine: accel.inference,
    });
    if (prahariResult.initialized) {
      log.info(`✓ PRAHARI v3: Sponge engine ready (Sentinel: ${prahariResult.sentinel ? 'NPU' : 'CPU'})`);
    } else {
      log.warn('⚠️  PRAHARI: sponge not initialized, ANNEX will use pure CSPRNG');
    }

    // 1. Initialize the Oracle system FIRST (provides codebase hash for identity)
    // This MUST happen before identity initialization
    this._initOracle();

    // 1a. Initialize AGUWA with oracle hash — derives Kuramoto natural frequency
    //     Same codebase hash → same ω → guaranteed phase-lock between nodes
    if (this.oracle?.selfHash) {
      aguwa.init(this.oracle.selfHash);
    }

    // 1a'. Initialize PeerPhaseBuffer with hardware telemetry from accel.js
    //      SharedArrayBuffer-backed peer state for zero-copy Worker handoff
    aguwa.initBuffer({ threads: accel.HW.threads, totalTops: accel.HW.totalTops });

    // 1b. Initialize time source detection (async — MA-902 SNMP init)
    await this._initTimeSource();

    // 1c. Seed AGUWA from GPS time (MA-902) so correctionMs is accurate from the start
    //     Without this, aguwa.now() = Date.now() + 0, and nodes on different machines
    //     will have >500ms divergence even when sharing the same GPS time server
    if (this.timeSource) {
      const status = this.timeSource.getStatus();
      if (status.ma902?.available && typeof status.ma902?.clockOffset === 'number') {
        // clockOffset is signed: GPS_time - system_time (seconds)
        // Positive = system behind hardware, negative = system ahead
        const offsetMs = status.ma902.clockOffset * 1000;
        if (Math.abs(offsetMs) >= 10 && Math.abs(offsetMs) < 60_000) {
          aguwa.calibrateFromHardware(Math.floor(Date.now() / 1000) + status.ma902.clockOffset);
        } else if (Math.abs(offsetMs) < 10) {
          log.debug('AGUWA: System clock within 10ms of hardware — no calibration needed');
        }
      }
    }

    // 1c. Register GPS jitter entropy source with PRAHARI (lazy — needs MANI)
    if (this.timeSource) {
      registerGPSJitterWithPrahari(prahari, this.timeSource);
    }

    // 2. Initialize identity - extract directory from database path
    // Pass the oracle so it can derive network name from codebase hash
    const dbDir = this.config.database.path.replace(/[/\\\\][^/\\\\]+\.db$/, '');
    this.dataDir = dbDir;  // used by FS hardening + DOKO persistence
    // ORDERING (2026-12-05, tamper-incident hardening): the instance lock
    // must be held BEFORE any identity write — a duplicate that only discovers
    // itself at post-init lock time has already rewritten machine-seed.json and
    // node-key.json under the running instance's guardian baseline (the 21:56
    // tamper storm was exactly this). The lock keys on persistentId, which the
    // seed file carries in plaintext — readable without full identity init.
    // First boot (no seed file) keeps the post-init acquisition path.
    try {
      const seedFilePath = join(dbDir, 'machine-seed.json');
      if (existsSync(seedFilePath)) {
        const seedJson = JSON.parse(readFileSync(seedFilePath, 'utf8'));
        if (seedJson?.persistentId) {
          await this._acquireHardwareLock(seedJson.persistentId);
        }
      }
    } catch (err) {
      if (/already running/.test(err.message)) throw err;
      log.warn('pre-identity instance lock probe failed — continuing to post-init lock', { error: err.message });
    }
    this.identity = new NodeIdentity(dbDir);
    await this.identity.init(this.config.node.name, this.config.node.region, this.oracle);

    // 2a. HARDWARE INSTANCE LOCK — one node per physical machine.
    // Every process on this box shares the machine seed, so a second
    // node process derives the SAME persistentId — the 1:1 hardware-to-
    // network bond, invariant across code upgrades (unlike canonical
    // node_id, whose signing key rotates per build). Pid-lockfile keyed
    // on it; a live pid holding it → this process exits.
    // YAKMESH_ALLOW_MULTI=1 bypasses for the multi-process dev harness.
    await this._acquireHardwareLock();

    // DOKO identity store — backs the /security/doko/* endpoints.
    // Persisted to <dbDir>/dokos.json; populated via creation APIs and
    // (future) KHATA DOKO announce.
    this.dokoRegistry = new DOKOStore();
    this._dokoStorePath = join(dbDir, 'dokos.json');
    if (existsSync(this._dokoStorePath)) {
      try {
        const dokos = JSON.parse(readFileSync(this._dokoStorePath, 'utf8'));
        const res = this.dokoRegistry.import(dokos, { local: true });
        if (res.imported || res.failed) {
          log.info(`📋 DOKO registry: restored ${res.imported} DOKOs (${res.failed} rejected)`);
        }
      } catch (e) {
        log.warn(`⚠️  DOKO registry restore failed: ${e.message}`);
      }
    }

    // Self-register the node's DOKO — bound to the identity key so KHATA
    // attestations verify against the same public key peers resolve via
    // KeyResolver. Deterministic dokoId (publicKey+NODE type) regenerates
    // identically each boot.
    try {
      const nodeDoko = DOKOGenerator.fromKeyPair(
        this.identity.identity.publicKey,
        this.identity.identity.secretKey,
        {
          type: DOKOTypes.NODE,
          claims: {
            nodeId: this.identity.identity.nodeId,
            networkName: this.identity.identity.networkName,
          },
          extensions: {
            persistentId: this.identity.getPersistentId(),
            capabilities: this.identity.identity.capabilities || ['mesh', 'gossip', 'relay'],
          },
        }
      );
      // Local self-registration — own pid, own key; rotation of the
      // machine pid under a new key is legitimate by definition here.
      const addRes = this.dokoRegistry.add(nodeDoko, { local: true });
      if (addRes.success) {
        this.selfDokoId = nodeDoko.dokoId;
        log.info(`📋 DOKO: node self-registered (${nodeDoko.dokoId.slice(0, 16)}…)`);
      } else {
        log.warn(`⚠️  DOKO self-registration rejected: ${addRes.error}`);
      }
    } catch (e) {
      log.warn(`⚠️  DOKO self-registration failed: ${e.message}`);
    }

    // Work-issuer DOKO — the node's authority to sign claim:receipts for
    // producers (c2c, Sonus Libre, FFPL…). A distinct service pid under
    // the same key; verifyReceipt returns 'accept' only when the issuer
    // is a Service-typed DOKO, so issuance without this entry settles as
    // 'observe' — real signature, unproven authority, zero shares.
    try {
      const seed = this.identity.machineSeed?.getSeed?.();
      if (seed) {
        this.issuerServicePid = computeServicePersistentId(seed, 'work-issuer');
        const issuerDoko = DOKOGenerator.fromKeyPair(
          this.identity.identity.publicKey,
          this.identity.identity.secretKey,
          {
            type: DOKOTypes.SERVICE,
            claims: {
              service: 'work-issuer',
              nodeId: this.identity.identity.nodeId,
              networkName: this.identity.identity.networkName,
            },
            extensions: { persistentId: this.issuerServicePid },
          }
        );
        const addRes = this.dokoRegistry.add(issuerDoko, { local: true });
        if (addRes.success) {
          this.issuerDokoId = issuerDoko.dokoId;
          log.info(`📋 DOKO: work-issuer registered (${issuerDoko.dokoId.slice(0, 16)}…)`);
        } else {
          log.warn(`⚠️  work-issuer DOKO rejected: ${addRes.error}`);
        }
      }
    } catch (e) {
      log.warn(`⚠️  work-issuer DOKO registration failed: ${e.message}`);
    }

    // 2b. Update codeProof and consensus with the initialized identity
    if (this.codeProof) {
      this.codeProof.nodeId = this.identity.identity?.nodeId;
    }

    // 3. Start mesh network WITH network fingerprint for code proof verification
    this.mesh = new MeshNetwork(this.identity, {
      wsPort: this.config.network.wsPort,
      // Pass network identity for peer verification
      networkId: this.genesisNetwork?.networkId,
      networkFingerprint: this.genesisNetwork?.fingerprint,
      // JHILKE: Pass oracle code hash for deterministic bootstrap key derivation
      codeHash: this.oracle?.selfHash,
      // JHILKE: Per-build nonce for bootstrap key + dialect strengthening
      buildNonce: this._buildNonce || null,
      // Per-peer rate limits — env-overridable for local testnets where a
      // loopback mesh generates WAN-impossible per-peer rates (every peer
      // forwards all traffic through a handful of loopback links).
      // Undefined fields fall through to ConnectionRateLimiter defaults.
      rateLimiter: {
        maxMessagesPerSecond: parseInt(process.env.YAKMESH_MAX_MSG_PER_SEC, 10) || undefined,
        maxMessagesPerMinute: parseInt(process.env.YAKMESH_MAX_MSG_PER_MIN, 10) || undefined,
        maxGossipPerSecond: parseInt(process.env.YAKMESH_MAX_GOSSIP_PER_SEC, 10) || undefined,
        maxRumorsPerMinute: parseInt(process.env.YAKMESH_MAX_RUMORS_PER_MIN, 10) || undefined,
      },
    });

    // Defensive: warn if buildNonce is missing — JHILKE bootstrap keys will
    // use empty string fallback, which STILL works (both sides derive from '')
    // but makes the key publicly derivable from source code alone.
    if (!this._buildNonce) {
      log.warn('⚠️  JHILKE: No buildNonce (data/manifest.json missing or has no buildNonce). Bootstrap keys are weakened.');
    } else {
      log.info(`🔑 JHILKE: buildNonce loaded (${this._buildNonce.slice(0, 12)}...)`);
    }

    await this.mesh.start();

    // 3a½. Wire JHILKE chirp events to KARMA for peer reputation
    if (this.mesh.jhilke) {
      this.mesh.jhilke.on('chirp:failed', ({ peerId, consecutiveFailures }) => {
        // After 3 consecutive failures, penalize via KARMA
        if (consecutiveFailures >= 3) {
          aguwa.updateKarma(peerId, -1);
          log.warn('JHILKE chirp failure → KARMA penalty', { peer: peerId.slice(0, 16), consecutiveFailures });
        }
      });
    }

    // 3a†. STUPA broadcast visibility — inbound signals and delivery receipts
    // surface in the journal. The beacon is mesh infrastructure: silent
    // operation would make its first real failure undebuggable.
    if (this.mesh.stupa) {
      this.mesh.on('stupa-message', (message) => {
        log.info('STUPA signal received', {
          id: message.id?.slice(0, 12),
          from: message.originNodeId?.slice(-8),
          priority: message.priority,
          hops: message.hopPath?.length || 0,
          payloadKeys: message.payload ? Object.keys(message.payload).slice(0, 6) : [],
        });
        // The beacon materializes: every surface that reads the notes
        // history — toasts, the yakbar ticker, the bay — lights at once.
        yakosNotes.notifyStupaSignal(message).catch(() => { });

        // SHERPA consumption — presence announcements are discovery input
        // by design (atlas: presence broadcast is "the input to peer
        // awareness"). A presence that crossed the mesh reaches peers the
        // HTTP crawl never can — LAN-only, NATed, mesh-internal nodes.
        if (message.payload?.kind === 'sherpa:presence') {
          this._consumePresence(message);
        }
      });

      // STUPA presence announcer — periodic ROUTINE heartbeat carrying
      // capability/availability. Sherpa's own beacon crawls reach outward
      // over HTTP; this flow carries the same awareness THROUGH the mesh.
      this._presenceTimer = setInterval(() => this._announcePresence(), 60000);
      this._presenceTimer.unref?.();
      setTimeout(() => this._announcePresence(), 5000).unref?.();
      this._presenceBook = new Map();  // nodeId → { availability, capabilities, ts }

      // The announcement shape: presence is CONTROL-PLANE data — small,
      // signed by the wire, expiring by cadence. Availability rides so
      // SAMUHA-class consumers can weigh peer load without probing.
      this._announcePresence = () => {
        if (!this.mesh?.stupa || !this.sherpa) return;
        let availability = null;
        try {
          const st = this.mesh.getSamuhaStatus?.();
          if (st) availability = {
            utilization: st.utilization ?? null,
            band: st.band ?? null,
            peers: st.peerCount ?? st.peers ?? null,
          };
        } catch { }
        this.mesh.stupa.broadcast({
          kind: 'sherpa:presence',
          nodeId: this.identity.identity.nodeId,
          persistentId: this.identity.getPersistentId?.() || null,
          networkName: this.genesisNetwork?.networkName || null,
          endpoints: {
            ws: this.sherpa.wsEndpoint || null,
            relay: this.sherpa.relayEndpoint || null,
            self: this.sherpa.selfEndpoint || null,
          },
          capabilities: this.sherpa.capabilities || {},
          availability,
          ts: Date.now(),
        }, { priority: 0, ttl: 6 });  // ROUTINE — presence is chatter, not alarm
      };

      this._consumePresence = (message) => {
        const pl = message.payload;
        if (!pl?.nodeId || pl.nodeId === this.identity.identity.nodeId) return;
        // freshness guard — replays and stale relays carry no awareness
        if (!pl.ts || Date.now() - pl.ts > 10 * 60 * 1000) return;
        if (this.sherpa?.registry) {
          this.sherpa.registry.upsert({
            nodeId: pl.nodeId,
            networkName: pl.networkName,
            endpoint: pl.endpoints?.self || null,
            wsEndpoint: pl.endpoints?.ws || null,
            relayEndpoint: pl.endpoints?.relay || null,
            capabilities: pl.capabilities || null,
            lastSeen: pl.ts,
          });
        }
        this._presenceBook?.set(pl.nodeId, {
          persistentId: pl.persistentId || null,
          availability: pl.availability,
          capabilities: pl.capabilities || null,
          ts: pl.ts,
        });
        log.debug('STUPA presence consumed', { from: pl.nodeId.slice(-8), persistentId: pl.persistentId });
      };
      this.mesh.on('stupa-receipt', (receipt) => {
        log.info('STUPA delivery receipt', {
          id: receipt.messageId?.slice(0, 12),
          from: receipt.receiverNodeId?.slice(-8),
          hops: receipt.hopCount,
        });
      });
    }

    // 3a. Register mesh arrival entropy source with PRAHARI (lazy — needs mesh)
    registerMeshEntropyWithPrahari(prahari, this.mesh);

    // 3a². Wire PRAHARI ↔ AGUWA bidirectional link:
    //   AGUWA → PRAHARI: Kuramoto residuals as sponge entropy (weight 6)
    //   PRAHARI → AGUWA: Mesh jitter variance modulates coupling strength
    this._aguwaEntropyLink = wireAguwaWithPrahari(prahari);

    // 3. Initialize replication
    this.replication = new ReplicationEngine(this.mesh, this.config.database.path);
    await this.replication.init();

    // 3b. Ensure user_profiles table exists in replication DB
    ensureProfileTable(this.replication);

    if (this.config.database.replication.enabled) {
      this.replication.startSync(this.config.database.replication.syncInterval);
    }

    // 4. Start gossip protocol
    this.gossip = new GossipProtocol(this.mesh, this.identity, {
      fanout: 3,
      helloInterval: 30000,
      // Relay info callback — gossip includes our relay endpoints in HELLO broadcasts
      getRelayInfo: () => this._getActiveRelayInfo(),
      // Relay connect callback — gossip tells us to register with a discovered relay
      connectRelay: (endpoint, nodeId) => this._registerWithRelay({ relayEndpoint: endpoint, nodeId: nodeId || `relay-${aguwa.now()}` }),
    });
    this.gossip.start();

    // 4a. Wire PRAHARI Commit-Reveal entropy protocol into gossip
    //     Registers as 'mesh-commit-reveal' entropy source (weight: 10, highest)
    //     Subscribes to prahari:entropy:commit / prahari:entropy:reveal rumor topics
    //     MANI: Epoch-aligned rounds based on time trust level
    //     SAKSHI: Witness validation + behavioral velocity monitoring
    this.commitReveal = wireCommitReveal({
      gossip: this.gossip,
      prahari,
      mesh: this.mesh,
      nodeId: this.identity.identity.nodeId,
      maniDetector: this.timeSource || null,
      sakshiMonitor: this.velocityMonitor || null,
      witnessMap: this._getWitnessMap?.() || new Map(),
      signFn: (data) => this.identity.sign(data),
      publicKey: this.identity.identity.publicKey,
    });

    // 4b. Wire profile gossip — handles 'profile:update' rumors
    wireProfileGossip({
      mesh: this.mesh,
      replication: this.replication,
      identity: this.identity,
    });

    // 4b2. Initialize Server Directory (C2C Lighthouse)
    //      Collects 'server:heartbeat' rumors from C2C game servers.
    //      Optional beacon file writer for yakmesh.dev public server list.
    this.serverDirectory = new ServerDirectory({
      beaconPath: process.env.SERVER_BEACON === 'true'
        ? join(this.config.publicDir || 'public', 'servers.json')
        : null,
    });
    this.serverDirectory.start();
    log.info('✓ Server Directory (C2C Lighthouse) started');

    // 4c. Initialize TME encoder + wire gossip
    //     Creates the TemporalMeshEncoder and listens for tme:* rumor topics
    //     Passes MANI timeSource for GPS/atomic timestamps, and a getter for
    //     the meshTimeReference (populated later by _startTimeHeartbeat)
    const { router: tmeRouter, encoder: tmeEncoder } = createTmeAPI({
      gossip: this.gossip,
      identity: this.identity,
      timeSource: this.timeSource || null,
      getMeshTimeRef: () => this.meshTimeReference || null,
      // writeLimiter is defined inside _startHttpServer (runs later than this
      // factory) — resolve it lazily at request time. The router can't serve
      // until mounted there anyway, so the limiter is always in place.
      writeLimiter: (req, res, next) => (this._writeLimiter ? this._writeLimiter(req, res, next) : next()),
      tmeTransportGetter: () => this.tmeTransport || null,
    });
    this.tmeEncoder = tmeEncoder;
    this.tmeRouter = tmeRouter;

    wireTmeGossip({
      mesh: this.mesh,
      encoder: this.tmeEncoder,
      nodeId: this.identity.identity.nodeId,
    });

    // 4d. Wire TME dedicated wire protocol (Step 25)
    //     Adds point-to-point TME_SLICE, TME_PROOF_REQUEST/RESPONSE,
    //     TME_RECONSTRUCT handlers for multi-path dispatch + on-demand recovery.
    //     Gossip remains the broadcast backbone; wire protocol adds targeted delivery.
    this.tmeTransport = wireTmeTransport({
      mesh: this.mesh,
      encoder: this.tmeEncoder,
      nodeId: this.identity.identity.nodeId,
      log,
    });

    // Handle incoming rumors (data from other nodes)
    this.mesh.on('rumor', (topic, data, origin) => {
      log.debug(`📨 Rumor [${topic}] from ${peerTag(origin)}`);

      // Handle different rumor topics
      if (topic === 'data_update') {
        this.replication.recordChange(data.table, data.rowId, data.operation, data.data);
      }

      // Handle code proof challenges
      if (topic === 'code_proof_challenge') {
        const response = this.codeProof.respondToChallenge(data);
        this.gossip.spreadRumor('code_proof_response', response);
      }

      // Handle code proof responses
      if (topic === 'code_proof_response') {
        this.codeProof.verifyResponse(data);
      }

      // Handle oracle-validated content
      if (topic === 'oracle_content') {
        this._handleOracleContent(data, origin);
      }

      // Handle iO network handshakes
      if (topic === 'network_handshake') {
        this._handleNetworkHandshake(data, origin);
      }

      // Handle content gossip (for public content delivery)
      if (topic === 'content') {
        if (this.contentStore) {
          this.contentStore._handleContentGossip(data, origin);
        }
      }

      // Handle time heartbeat gossip (MANI grandmaster time propagation)
      if (topic === 'time:heartbeat') {
        this._handleTimeHeartbeat(data, origin);
      }

      // Handle pulse heartbeats (consensus-ready chain + yakcoin claims)
      if (topic === 'pulse:heartbeat') {
        this._handlePulseHeartbeat(data, origin);
      }

      // Handle claim attestations (k-of-m witness quorum)
      if (topic === 'claim:attest') {
        this.attestationGossip?.receive(data, origin);
      }

      // Audit verdicts — foreign auditors' signed results count toward
      // witnessed audit labor (ServiceAudit) and spread fraud evidence.
      if (topic === 'audit:verdict') {
        if (this.auditDuty?.recordVerdict(data)) this._watchJudgment(data);
      }

      // Handle YAK-TUN route announcements (multi-hop vIP routing +
      // wire-B UDP endpoints). The sender's real IP comes from our
      // transport to them when connected; announces that arrive multi-hop
      // may carry data.tunHost for WAN-reachable endpoints.
      if (topic === 'tun:announce' && data?.nodeId && data?.vIp) {
        const originPeer = this.mesh?.peers?.get(data.nodeId);
        let originHost = originPeer?.ws?._clientIp
          || (originPeer?.endpoint || '').match(/^wss?:\/\/\[?([^\]:\/]+)/)?.[1]
          || null;
        // A tunnel IP is not a real UDP target — underlay endpoints are
        // always on the physical network.
        if (originHost && MeshNetwork._isTunnelIp(originHost)) originHost = null;
        this.yakTun?.handleAnnounce(data, originHost);
      }

      // Handle C2C server heartbeats (Lighthouse directory)
      if (topic === 'server:heartbeat') {
        this.serverDirectory?.handleHeartbeat(data, origin);
      }

      // Mailbox directory gossip — fresh servers.json copies distributed
      // through the mesh so directory reads never need host contact.
      // Shape-checked; individual entries are ML-DSA-signed beacons that
      // consumers verify at crawl time — forged entries die at use.
      if (topic === 'mbox:directory' && data?.body && typeof data.ts === 'number'
        && Array.isArray(data.body.servers)) {
        if (!this._dirCache || data.ts > this._dirCache.ts) {
          this._dirCache = { body: data.body, ts: data.ts };
        }
      }

      // ── ACT (AGUWA Coordinated Transition) gossip topics ──

      // Handle ACT proposal from an upgraded node
      if (topic === 'act:proposal') {
        this._handleACTProposal(data, origin);
      }

      // Handle ACT consent from a peer
      if (topic === 'act:consent') {
        this._handleACTConsent(data, origin);
      }

      // Handle ACT state broadcast from a peer (PREPARE/READY/SWITCH)
      if (topic === 'act:state') {
        this._handleACTStateGossip(data, origin);
      }

      // Handle signed upgrade announcements (the "what" — ACT is the "when")
      if (topic === 'upgrade:proposal') {
        this._handleUpgradeProposal(data, origin);
      }

      // Pull-repair: a peer holds our ACT proposal but missed the offer —
      // re-gossip the live announcement. Verification is structural: only
      // respond while the round is actually live, and only with the offer
      // we ourselves signed and announced (never relayed third-hand).
      if (topic === 'upgrade:offer-request') {
        const closeMs = this._pendingACTProposal?.consentCloseMs ?? null;
        const roundLive = closeMs ? Date.now() < closeMs : !!this._acceptedUpgrade;
        if (this._announcedOffer && roundLive) {
          log.warn('UPDATE: re-announcing offer on peer request', {
            requester: peerTag(data.requester || '?'), targetEpoch: data.targetEpoch,
          });
          this.gossip.spreadRumor('upgrade:proposal', this._announcedOffer);
        }
      }

      // Handle post-upgrade landing witnesses — the rumor can only ride
      // this mesh when the sender's codebase fingerprint equals ours, so
      // the transport itself is the same-files proof.
      if (topic === 'upgrade:landed') {
        this._handleUpgradeLanded(data, origin);
      }
    });

    // 4b. Start periodic time heartbeat gossip broadcast
    this._startTimeHeartbeat();

    // 4b½. PULSE consensus-ready heartbeat chain (1 s cadence) — the
    // transport for yakcoin contribution claims via meshState
    this.pulseSync = new PulseSync({
      nodeId: this.identity.identity.nodeId,
      signFn: (data) => this.identity.sign(data),
      chainStateFile: join(this.config?.node?.dataDir || './data', 'pulse-chain.json'),
    });
    this.claimLedger = new ClaimLedger({
      nodeId: this.identity.identity.nodeId,
      dokoRegistry: this.dokoRegistry,
    });
    // Issuer receipts delivered to us, keyed epoch → jobId → receipt.
    // Bounded and epoch-pruned; consumed by contributionMeshState via
    // the receipt provider below.
    this.receiptBook = new Map();
    setReceiptProvider((epoch, nodeId, seal) => {
      const bucket = this.receiptBook.get(epoch);
      if (!bucket) return null;
      const out = [];
      for (const r of bucket.values()) {
        if (r.workerNode === nodeId && Array.isArray(r.seal)
            && r.seal.every((q, i) => q === seal[i])) out.push(r);
      }
      // Prune stale epochs — keep current and the one closing.
      for (const e of this.receiptBook.keys()) {
        if (e < epoch - 1) this.receiptBook.delete(e);
      }
      return out.length ? out : null;
    });
    // Self-executed job material — producers deposit via
    // /api/jobs/deposit; the contribution layer drains them into a
    // committed batch at claim-build (jobRoot = sha3_256 of the
    // concatenated results, bound to claimRef nodeId:epoch). Only
    // consulted when no receipts committed this epoch.
    this.jobStore = new JobStore();
    setJobProvider((epoch, nodeId) => this.jobStore.commitFor(nodeId, epoch));
    this.witnessedTime = new WitnessedTime({
      nodeId: this.identity.identity.nodeId,
      now: () => aguwa.now(),
    });
    this.claimLedger.on('fork', (ev) =>
      log.error('PULSE fork evidence', { node: ev.nodeId.slice(0, 16), seq: ev.sequence }));
    // Claim-ledger evidence → KARMA. These already log at warn inside the
    // ledger; the subscription is the escalation path — a node emitting
    // forged seals/proofs or conflicting attestations is failed
    // verification, same class as a critical velocity anomaly.
    const claimEvidence = (kind) => (ev) => {
      const nid = ev.yakmeshNodeId || ev.nodeId;
      log.error(`PULSE ${kind} evidence`, { node: nid?.slice(0, 24), epoch: ev.epoch });
      if (nid && nid !== this.identity.identity.nodeId) {
        this.karmaModel?.recordDokoVerification(nid, { passed: false, reason: `claim-ledger ${kind}` });
      }
    };
    this.claimLedger.on('sealFailure', claimEvidence('seal-failure'));
    // A sealFailure whose subject self-asserted is self-incriminating:
    // the signed assertion commits a leaf consensus can recompute the
    // seal for — unframeable BadSeal evidence.
    this.claimLedger.on('sealFailure', (ev) => {
      if (ev.claimAssert && ev.leaf) this._collectSlashEvidence('badSeal', ev);
    });
    this.claimLedger.on('proofForgery', claimEvidence('proof-forgery'));
    this.claimLedger.on('bindingConflict', claimEvidence('binding-conflict'));
    this.claimLedger.on('attestationConflict', claimEvidence('attestation-conflict'));
    this.claimLedger.on('receiptForgery', claimEvidence('receipt-forgery'));
    this.attestationGossip = new AttestationGossip({
      nodeId: this.identity.identity.nodeId,
      publicKey: this.identity.identity.publicKey,
      sign: (data) => this.identity.sign(data),
      claimLedger: this.claimLedger,
      // Canon (slashable) assertions are keystore-signed — the
      // canonical node id derives from that key, not the gossip key.
      canonicalNodeId: () => this._canonicalNodeId,
      canonSign: keystoreSign,
      canonPubkey: () => this._keystorePubkey,
      canonHwFp: () => this._keystoreHwFp,
      // Attester personhood — the same seed-derived identity the
      // claim layer binds; our canon proofs carry the pid triple so
      // witness karma accrues to the account across key rotation.
      persistentIdentity: () => this.identity.getPersistentIdentity(),
    });
    /** Evidence payloads ready for yakcoind to assemble as EvidenceTx —
     *  each is a verified deterministic artifact (never fabricated). */
    this.pendingSlashEvidence = [];
    this.attestationGossip.on('attesterEquivocation', (ev) =>
      this._collectSlashEvidence('equivocation', ev));
    // Two attesters reporting different seals for the same claim — evidence,
    // but ambiguous attribution (either witness could be lying), so log
    // rather than penalize.
    this.attestationGossip.on('sealConflict', (ev) =>
      log.error('PULSE seal-conflict evidence', {
        claim: ev.claimKey?.slice(0, 24), attester: ev.attester?.slice(0, 16),
      }));
    this.attestationGossip.on('claimEquivocation', (ev) =>
      log.error('PULSE claim-equivocation evidence', {
        claim: ev.claimKey?.slice(0, 24), attester: ev.attester?.slice(0, 16),
      }));

    // 4c. AUDIT DUTY — assigned spot-recompute of witnessed claims.
    //     Assignment is drawn from the epoch's committed claim-set
    //     root (unbiasable, deterministic across the witnessed set) —
    //     auditors are picked, they don't volunteer. Sleeps/wakes on
    //     witnessed activity: the epoch-close hook only plans audits
    //     over claims carrying NONZERO jobRoots (real work committed),
    //     so an empty job pipeline yields an empty plan — dormant by
    //     construction, not by a flag. recompute dispatches on
    //     spec.kind via the verifier registry — kinds we can't
    //     execute abort the audit (auditor-side), never withhold
    //     the claimer.
    // Deterministic-job verifier registry — spec.kind routes here.
    // Kinds we can't execute abort the audit (auditor-side), never
    // withhold the claimer.
    const jobVerifiers = {
      // Jobs are identity-bound — recompute against the CLAIMER's
      // nodeId (never ours; that would manufacture false work-fraud).
      // expectedResult dispatches both defined deterministic kinds:
      //   sha3chain      {kind, nonce, rounds} — sequential chain
      //   mkc-sha3batch  {kind, nonce, count}  — bit-exact fold in JS
      sha3chain: {
        recompute: async (spec, claimerId) => Buffer.from(
          expectedResult({ type: 'sha3chain', rounds: spec.rounds },
            spec.nonce, claimerId), 'hex'),
      },
      'mkc-sha3batch': {
        recompute: async (spec, claimerId) => Buffer.from(
          expectedResult({ type: 'mkc-sha3batch', count: spec.count },
            spec.nonce, claimerId), 'hex'),
      },
    };
    // Epoch batch — JobStore commits N deposits as one reveal:
    // spec {kind:'job-batch', jobs:[spec…]}, result = concat(results).
    // Recompute each member via this same registry, concatenate in
    // order — byte-exact with the claimer's material.
    jobVerifiers['job-batch'] = {
      recompute: async (spec, claimerId) => {
        if (!Array.isArray(spec.jobs)) throw new Error('bad batch spec');
        const parts = [];
        for (const js of spec.jobs) {
          const v = jobVerifiers[js?.kind];
          if (!v) throw new Error(`no-verifier:${js?.kind ?? 'none'}`);
          parts.push(Buffer.from(await v.recompute(js, claimerId)));
        }
        return Buffer.concat(parts);
      },
    };
    // zonegen — the c2c world generator (C2C-YAKCOIN-JOBS.md class P1).
    // Seed-bound, not identity-bound: same spec → same bytes on any
    // auditor. -job mode emits the exact result JSON the claimer
    // deposited. Unregistered when the binary is absent (honest
    // incapability — audits abort, they don't withhold).
    const ZONEGEN_BIN = process.env.C2C_ZONEGEN_BIN
      || `${process.env.HOME}/Desktop/YakOS/c2c/native/zonegen`;
    if (existsSync(ZONEGEN_BIN)) {
      const execFileP = promisify(execFile);
      jobVerifiers['zonegen'] = {
        recompute: async (spec) => {
          const args = ['-job', '-seed', String(spec.seed),
            '-biome', String(spec.biome ?? 'base'),
            '-zone', String(spec.zone ?? 0),
            '-depth', String(spec.depth ?? 0),
            '-w', String(spec.w ?? 96), '-h', String(spec.h ?? 96)];
          if (spec.season) args.push('-season', String(spec.season));
          if (spec.loot?.count) {
            args.push('-loot', String(spec.loot.count),
              '-lootlvl', String(spec.loot.level ?? 1));
            if (spec.loot.unique) args.push('-lootunique');
          }
          const { stdout } = await execFileP(ZONEGEN_BIN, args,
            { encoding: 'buffer', maxBuffer: 8 * 1024 * 1024, timeout: 60000 });
          return stdout;
        },
      };
    }
    this.auditDuty = new AuditDuty({
      nodeId: this.identity.identity.nodeId,
      publicKey: this.identity.identity.publicKey,
      sign: (data) => this.identity.sign(data),
      send: (peerId, msg) => this.mesh.sendTo(peerId, msg),
      verifiers: jobVerifiers,
      jobStore: this.jobStore,
      // Keystore canon for mismatch verdicts — slashable judgments.
      canonicalNodeId: () => this._canonicalNodeId,
      canonSign: keystoreSign,
      canonPubkey: () => this._keystorePubkey,
    });
    /** claimRef → Map(verdictHash → Map(auditorId → canon)) — bonded
     *  witness quorum collection for Judgment evidence. */
    this._judgmentWatch = new Map();
    this.mesh.on('audit:request', (msg) => this.auditDuty.handleRequest(msg));
    this.mesh.on('audit:reveal', (msg) => this.auditDuty.handleReveal(msg));
    // Issuer receipts — a game authority attests OUR work; we hold it
    // until the epoch claim commits it (jobRoot = AVOTH commitment).
    this.mesh.on('claim:receipt', (msg) => this._handleClaimReceipt(msg));
    this.auditDuty.on('resultFraud', claimEvidence('audit-result-fraud'));
    // Verdicts ride gossip — audit labor is witnessed, not self-reported,
    // and fraud evidence spreads with it.
    this.auditDuty.on('verdict', (v) => {
      // Cargo-only: verdicts propagate inside entropy frames. A node can't
      // observe its own indictment spreading — and failed-chirp peers
      // can't receive evidence at all (covert by construction, not policy).
      this._evCargoRing?.push({ ...v, id: v.id || `av:${v.epoch ?? 0}:${v.auditId ?? ''}` });
      if (this._evCargoRing && this._evCargoRing.length > 64) this._evCargoRing.shift();
      this._watchJudgment(v); // our own verdict is a witness too
    });
    this.auditDuty.on('auditWithheld', (ev) =>
      log.warn('PULSE audit withheld', {
        claim: ev.claimRef?.slice(0, 24), claimer: ev.claimerId?.slice(0, 16),
        reason: ev.reason,
      }));

    // 4d½. ECHO — latency cartography (probe/response) + peer-measured
    //      compute challenges. Closes the self-measured-stopwatch gap:
    //      the challenger's clock times the responder's work minus the
    //      measured network median. Forgery-grade failures (bad sig,
    //      wrong result, work mismatch) escalate to KARMA like
    //      claim-ledger evidence; timing anomalies only log — load is
    //      ambiguous, never proof.
    // Capability bands — self-benchmark once (~150ms + a bridge batch)
    // so we declare honest classes in every echo:result and hold peers
    // to theirs. sha3chain measures the JS path; mkc-sha3batch goes
    // through the integrated pq-bridge (bit-accurate CPU/GPU/NPU) so
    // its band reflects silicon. Measured capability, never SKU names.
    const ourBand = await capabilityBands.benchmark(2048, 3, this.identity.identity.nodeId);
    log.info('ECHO capability bands measured', {
      bands: ourBand.bands,
      mkcDevice: ourBand.measured['mkc-sha3batch']?.device || 'bridge-down',
    });
    this.envelopeController = new EnvelopeController();
    this.echoStack = wireEcho({
      mesh: this.mesh,
      nodeId: this.identity.identity.nodeId,
      publicKey: this.identity.identity.publicKey,
      sign: (data) => this.identity.sign(data),
      bands: { hint: ourBand.bands, envelopeFor: capabilityBands.envelopeFor },
      integrityHint: yakosIntegrity.integrityHint,
      controller: this.envelopeController,
      opts: { challengeIntervalMs: 120000 },
    });
    this.echoStack.challenger.on('failed', (ev) => {
      log.error('ECHO challenge forgery-grade failure', {
        peer: ev.peerId?.slice(0, 16), reason: ev.reason,
      });
      yakosNotes.notifySecurityAlert({
        kind: 'forgery',
        summary: 'A peer failed an ECHO challenge at forgery grade',
        detail: `peer ${ev.peerId?.slice(0, 16) || '?'}: ${ev.reason || 'unknown'}`,
      }).catch(() => {});
      if (ev.peerId && ev.peerId !== this.identity.identity.nodeId) {
        this.karmaModel?.recordDokoVerification(ev.peerId, {
          passed: false, reason: `echo-challenge ${ev.reason}`,
        });
      }
    });
    this.echoStack.challenger.on('anomaly', (ev) =>
      log.warn('ECHO conformance anomaly', {
        peer: ev.peerId?.slice(0, 16), band: ev.band,
        declared: ev.envelope?.band,
        computeMs: Math.round(ev.computeNs / 1e6),
      }));
    this.echoStack.challenger.on('timeout', (ev) =>
      log.debug('ECHO challenge timeout', { peer: ev.peerId?.slice(0, 16) }));

    // 4d¾. Claim durability — at epoch close the witnessed claim set is
    //      canonically encoded and TME-dispersed (each slice to ≤3
    //      different peers), so the pay-per-share record survives a
    //      witness going dark. Recovery: deterministic streamId +
    //      TME_RECONSTRUCT + leaf cross-check against attested content.
    this.claimDurability = new ClaimDurability({
      nodeId: this.identity.identity.nodeId,
      claimLedger: this.claimLedger,
      encoder: this.tmeEncoder,
      transport: this.tmeTransport,
      attestGossip: this.attestationGossip,
    });
    this.claimDurability.on('recoveryAnomaly', (ev) =>
      log.warn('claim-set recovery anomaly', {
        epoch: ev.epoch, rejected: ev.rejected, unattested: ev.unattested,
      }));

    // 4e. KHATA trust tier — v2.4 networked trust (accumulate-only)
    this._initKhataTrust();

    this._startPulseHeartbeat();
    this._startAttestationLoop();

    // 4c. Start AGUWA → GeoProof propagation delay feed
    this._startAguwaGeoFeed();

    // 4d. ACT: Wire JHILKE state machine events + trigger proposal on first peer
    this._initACT();

    // Annex messages handled directly in mesh._handleMessage() — no separate routing needed

    // 5. Initialize content store for public delivery
    this.contentStore = new ContentStore({
      dataDir: this.config.database?.contentPath || './data/content',
    });
    await this.contentStore.init(this);

    // 5b. Annex — initialized inside mesh.start(), no duplicate instance needed
    log.info('✓ Annex channel ready (single instance in mesh layer)');

    // 5c. Initialize KOMM stack (KATHA + VANI + YURT + GUMBA)
    this._initKommStack();

    // 5d. Initialize DARSHAN content streaming gateway
    this._initDarshan();

    // 5e. Initialize NAKPAK onion routing
    this._initNakpak();

    // 5f. Initialize SAKSHI witness consensus
    this._initSakshi();

    // 5g. Initialize KARMA trust model (fed by SAKSHI)
    this._initKarma();
    this._initStrikeEnforcement();
    this._initDomainConsensus();
    await this._initYakTun();
    this._initMeshMailboxForward();
    await this._initSeva();
    this._initUpdateTransfer();
    await this._initTernaryHarmonization();

    // 5i. Initialize SHERPA for decentralized peer discovery
    this.sherpa = new SherpaDiscovery({
      nodeId: this.identity.identity.nodeId,
      networkName: this.genesisNetwork?.networkName,
      publicKey: this.identity.identity.publicKey,
      signFn: (data) => this.identity.sign(data),
      verifyFn: (data, sig, pubKey) => this.identity.verify(data, sig, pubKey),
      selfEndpoint: this.config.sherpa?.selfEndpoint || null,
      wsEndpoint: this.config.sherpa?.wsEndpoint || null,
      relayEndpoint: this.config.sherpa?.relayEndpoint || null,
      capabilities: {
        wsPort: this.config.network.wsPort,
        httpPort: this.config.network.httpPort,
        supportsAnnex: true,
        supportsNakpak: !!this.nakpakRouter,
        supportsKomm: !!(this.kathaHub && this.gumbaHub),
        supportsDarshan: !!this.darshanGateway,
        supportsGossip: true,
      },
      seedEndpoints: this.config.sherpa?.seeds || [],
    });
    this.keyResolver?.attachSherpa(this.sherpa);

    // Expose SHERPA registry on mesh so ANNEX can look up relay peer public keys
    this.mesh.sherpa = this.sherpa;

    // Start SHERPA if seeds are configured or selfEndpoint is set
    if (this.config.sherpa?.enabled !== false) {
      // Wire SHERPA auto-connect: when crawl discovers peers, connect outbound
      this.sherpa.on('crawl-complete', ({ peersFound }) => {
        if (peersFound > 0) {
          this._sherpaAutoConnect();
        }
      });
      this.sherpa.start();
      log.info('✓ SHERPA discovery initialized (decentralized peer discovery)');
    }

    // 5i. Wire mesh → HTTP relay bridge
    // Route direct messages (sendTo) via relay when no WS connection
    this.mesh.on('outbound-relay', (targetNodeId, msg) => {
      if ((this._relayPollers && this._relayPollers.has(targetNodeId)) ||
        (this._relayClients && this._relayClients.has(targetNodeId))) {
        this._queueRelayMessage(targetNodeId, msg);
      } else {
        log.debug(`No relay path to ${peerTag(targetNodeId)}`);
      }
    });

    // Wire gossip broadcasts → relay bridge
    // This covers both directions:
    //   - _relayPollers: nodes WE poll (we initiated relay connection)
    //   - _relayClients: nodes that poll US (they registered with our relay)
    this.mesh.on('outbound-gossip', (msg, excludeNodeIds = []) => {
      const excludeSet = new Set(excludeNodeIds);

      // Queue for nodes we actively poll (outbound relay connections)
      if (this._relayPollers && this._relayPollers.size > 0) {
        for (const [relayNodeId] of this._relayPollers) {
          if (!excludeSet.has(relayNodeId) && relayNodeId !== msg.origin) {
            this._queueRelayMessage(relayNodeId, msg);
          }
        }
      }

      // Queue for nodes that registered to poll us (inbound relay clients)
      if (this._relayClients && this._relayClients.size > 0) {
        for (const [clientNodeId] of this._relayClients) {
          if (!excludeSet.has(clientNodeId) && clientNodeId !== msg.origin) {
            this._queueRelayMessage(clientNodeId, msg);
          }
        }
      }
    });

    // 5j. Expire stale relay clients (no poll for 5 minutes)
    this._relayExpiryInterval = setInterval(() => {
      if (!this._relayClients || this._relayClients.size === 0) return;
      const now = aguwa.now();
      const RELAY_CLIENT_TTL = 5 * 60 * 1000; // 5 minutes
      for (const [clientNodeId, lastSeen] of this._relayClients) {
        if (now - lastSeen > RELAY_CLIENT_TTL) {
          this._relayClients.delete(clientNodeId);
          // Also clear any queued messages and cached keys for expired client
          if (this._relayOutbox) this._relayOutbox.delete(clientNodeId);
          if (this.mesh?._relayPeerKeys) this.mesh._relayPeerKeys.delete(clientNodeId);
          if (this._mailboxKemPubs) this._mailboxKemPubs.delete(clientNodeId);
          if (this._mailboxHandles) {
            for (const [h, nid] of this._mailboxHandles) {
              if (nid === clientNodeId) this._mailboxHandles.delete(h);
            }
          }
          log.debug(`Relay client expired: ${peerTag(clientNodeId)}`);
        }
      }
    }, 60000); // Check every minute

    // 5k. Start scheduled ML workloads through ComputeScheduler
    this._startScheduledWorkloads();

    // 6. Start HTTP server
    await this._startHttpServer();

    // 6a. YAKGATE — local web gateway for yakbrowse et al. Loopback-only
    // forward proxy: browser traffic flows through the node (the mesh is
    // the browser's security net), and YakMesh-Challenge responses get a
    // signed PID attestation retry. See server/gate.js + CONFIDENTIAL spec.
    try {
      const { YakGate } = await import('./gate.js');
      // pointer advertised to sites: selfEndpoint > env > bound local port
      const authEndpoint = this.config.sherpa?.selfEndpoint
        || process.env.YAKMESH_AUTH_ENDPOINT
        || `http://127.0.0.1:${this.boundHttpPort || 3080}`;
      this.gate = new YakGate({ port: parseInt(process.env.YAKMESH_GATE_PORT || '3089', 10),
                                authEndpoint });
      await this.gate.start();
      log.info(`  GATE:       ✓ local web gateway at http://127.0.0.1:${this.gate.port}`);
    } catch (e) {
      log.warn(`  GATE:       unavailable (${e.message}) — node continues without it`);
    }

    // 6b. Attach KOMM WebSocket upgrade paths to HTTP server
    this._initKommWebSocket();

    // 7. Connect to bootstrap nodes (non-blocking — runs in background)
    this._connectToBootstrap();

    // 7b. Auto-register with relay peers from YAKMESH_RELAY_PEERS env var
    this._connectToRelayPeers();

    // 7. Initialize PeerQuanta integration (if enabled)
    if (this.config.peerquanta?.enabled) {
      await this._initAdapter();
    }

    // 8. Initialize Website Adapter (if website directory exists)
    if (this.config.website?.enabled !== false) {
      await this._initWebsiteAdapter();
    }

    // 8b. Initialize YakAI Adapter (compute bridge for yakai)
    if (process.env.YAKMESH_YAKAI_ENABLED !== 'false') {
      await this._initYakaiAdapter();
    }

    // 9. Initialize YAK:// Protocol Handler
    await this._initProtocolHandler();

    log.info('\n✓ Yakmesh Node is running!\n');
    log.info(`  Node ID:    ${this.identity.identity.nodeId}`);
    log.info(`  HTTP:       http://localhost:${this.boundHttpPort || this.config.network.httpPort}`);
    log.info(`  YAK://      yak://dashboard  (register with: yakmesh protocol register)`);
    log.info(`  WebSocket:  ws://localhost:${this.mesh.boundPort || this.config.network.wsPort}`);
    log.info(`  Algorithm:  ML-DSA-65 (Post-Quantum)`);
    log.info(`  Oracle:     ✓ ${this.oracle.selfHash.slice(0, 16)}...`);
    log.info(`  Network:    ${this.genesisNetwork.networkName} (${this.genesisNetwork.networkId})`);
    log.info('');
    log.info('  Quick Access:');
    log.info(`    Dashboard:     http://localhost:${this.boundHttpPort || this.config.network.httpPort}/dashboard`);
    log.info(`    Documentation: http://localhost:${this.boundHttpPort || this.config.network.httpPort}/docs/`);
    log.info(`    Health:        http://localhost:${this.boundHttpPort || this.config.network.httpPort}/health`);
    log.info('');
    log.info('  CLI shortcuts:   yakmesh open dashboard | yakmesh open docs');
    if (this.contentStore) {
      const stats = this.contentStore.getStats();
      log.info(`  Content:    ${stats.totalObjects} objects (${stats.verified} verified)`);
    }
    if (this.mesh?.annex) {
      log.info(`  Annex:      ✓ Encrypted P2P ready`);
    }
    if (this.kathaHub) {
      log.info(`  KOMM:       ✓ KATHA + VANI + YURT + GUMBA at /komm/`);
    }
    if (this.darshanGateway) {
      log.info(`  DARSHAN:    ✓ Content streaming at /darshan/`);
    }
    if (this.nakpakRouter) {
      log.info(`  NAKPAK:     ✓ Onion routing active (${this.nakpakRouter.knownNodes.size} known nodes)`);
    }
    if (this.sakshiWitness) {
      log.info(`  SAKSHI:     ✓ Witness consensus active`);
    }
    if (this.karmaModel) {
      log.info(`  KARMA:      ✓ Trust model active (SAKSHI → trust pipeline)`);
    }
    if (this.kommWss) {
      log.info(`  KOMM WS:    ✓ Real-time at ws://localhost:${this.boundHttpPort || this.config.network.httpPort}/komm/ws`);
    }
    if (this.sherpa) {
      log.info(`  SHERPA:     ✓ Beacon at /.well-known/yakmesh/beacon`);
    }
    // ACCEL status line
    {
      const a = accel.HW;
      const accelParts = [];
      if (a.nativeSha3) accelParts.push('SHA3');
      if (a.avx512) accelParts.push('AVX-512');
      if (a.nvGpu) accelParts.push(`GPU(${a.nvGpuName}, ${a.nvGpuTops}T)`);
      if (a.amdNpu) accelParts.push(`NPU(${a.amdNpuTops}T)`);
      if (a.totalTops > 0) accelParts.push(`∑${a.totalTops}TOPS`);
      if (a.nativePQ) accelParts.push(`PQ(${a.nativePQBackend})`);
      if (accelParts.length > 0) {
        log.info(`  ACCEL:      ⚡ ${accelParts.join(' + ')}`);
      } else {
        log.info(`  ACCEL:      ○ pure-JS (install liboqs-node / onnxruntime-node for acceleration)`);
      }
      // Scheduler status
      const sched = accel.scheduler.getStatus();
      if (sched.initialized) {
        const devNames = Object.keys(sched.devices).map(d => d.toUpperCase()).join('+');
        const totalSlots = Object.values(sched.devices).reduce((s, d) => s + d.queue.capacity, 0);
        log.info(`  SCHEDULER:  ✓ ${devNames} heterogeneous (${totalSlots} queue slots, ${sched.routing.mode} routing)`);
      }
    }
    if (this.adapter) {
      log.info(`  Adapter:    ✓ Enabled`);
    }
    if (this.websiteAdapter && this.websiteAdapter.manifests.size > 0) {
      log.info(`  Website:    ✓ ${this.websiteAdapter.manifests.size} site(s) at /site/`);
    }
    log.info('');

    // 9a. Upgrade pipe server with anti-cheat ops (identity/karma/oracle now available)
    if (isPipeServerRunning()) {
      upgradePipeAntiCheat({
        identity: this.identity,
        karmaLimiter: getKarmaRateLimiter(),
        oracle: this.oracle,
        gossip: this.gossip,
        serverDirectory: this.serverDirectory,
      });
    }

    // 10. Start Time API (HTTP bridge to MA-902 GPS time server)
    try {
      await startTimeApi();
      log.info('  TIME API:   ✓ GPS telemetry at http://localhost:3099/api/time');
    } catch (err) {
      log.warn(`  TIME API:   ⚠️  Failed to start: ${err.message}`);
    }

    // 11. Start Caddy reverse proxy (HTTPS/443 with auto Let's Encrypt)
    // Only starts if YAKMESH_DOMAIN env var is set
    if (this.config.caddy?.enabled && this.config.caddy?.domain) {
      try {
        this.webServer = new YakmeshWebServer({
          domain: this.config.caddy.domain,
          autoHttps: this.config.caddy.autoHttps !== false,
          acmeEmail: this.config.caddy.acmeEmail,
          nodeProxy: true,
          nodeHttpPort: this.boundHttpPort || this.config.network.httpPort,
          nodeWsPort: this.mesh.boundPort || this.config.network.wsPort,
          root: './htdocs',
          logPath: './logs',
        });
        await this.webServer.start();
        log.info(`  CADDY:      ✓ HTTPS reverse proxy at https://${this.config.caddy.domain}`);
        log.info(`              → HTTP:${this.boundHttpPort || this.config.network.httpPort} WS:${this.mesh.boundPort || this.config.network.wsPort}`);
      } catch (err) {
        log.warn(`  CADDY:      ⚠️  Failed to start: ${err.message}`);
      }
    }

    return this;
  }

  // ═══════════════════════════════════════════════════════════════════════
  // ACT — AGUWA Coordinated Transition
  //
  // Coordinates code upgrades across the mesh using AGUWA epoch boundaries,
  // JHILKE PREPARE/READY/SWITCH state machine, and MANTRA gossip propagation.
  // Triggered internally when manifest hash ≠ oracle selfHash on startup.
  // ═══════════════════════════════════════════════════════════════════════

  /**
   * Initialize ACT subsystem. Called once after gossip is ready.
   * Wires JHILKE state events to gossip propagation and listens for
   * first peer connection to trigger proposal if upgrade detected.
   */
  /**
   * Assemble a slashable evidence payload for a witnessed fraud event.
   * The missing link consensus needs is the subject's hw_fingerprint
   * (binds keystore pubkey → canonical AVOTH identity) — resolved via
   * peer persistentId → DOKO extensions. Unresolvable → logged, never
   * fabricated. yakcoind assembles the EvidenceTx; it owns the UTXO.
   */
  /**
   * Judgment quorum watch — a 'mismatch' verdict carrying a valid
   * keystore canon is a bonded witness to fraud. ≥JUDGMENT_QUORUM
   * distinct auditors asserting the same verdict_hash on the same
   * claim assemble a Judgment EvidenceTx payload.
   */
  _watchJudgment(v) {
    if (v.verdict !== 'mismatch' || !v.canon || !v.epoch) return;
    const canon = v.canon;
    const claimerNode = v.claimRef?.split(':')[0];
    if (!/^[0-9a-f]{64}$/.test(claimerNode || '')) return;
    const canonRef = selfClaimRef(claimerNode, v.epoch);
    const vhash = judgmentVerdictHash(canonRef, VERDICT_MISMATCH);
    if (canon.claimRef !== canonRef || canon.value !== vhash) return;
    if (!verifyAssertion(canon, canon.pubkey)) return;
    // Cross-check canon.nodeId vs the auditor's own witnessed claim.
    const witClaim = this.claimLedger?.epochs?.get(v.epoch)?.get(v.from);
    if (witClaim && canon.nodeId !== witClaim.nodeId) return;

    let byVerdict = this._judgmentWatch.get(v.claimRef);
    if (!byVerdict) {
      byVerdict = new Map();
      this._judgmentWatch.set(v.claimRef, byVerdict);
    }
    let witnesses = byVerdict.get(vhash);
    if (!witnesses) { witnesses = new Map(); byVerdict.set(vhash, witnesses); }
    witnesses.set(v.from, canon);
    if (this._judgmentWatch.size > 512) {
      this._judgmentWatch.delete(this._judgmentWatch.keys().next().value);
    }
    if (witnesses.size >= JUDGMENT_QUORUM) {
      this._collectSlashEvidence('judgment', {
        claimerId: v.claimerId, epoch: v.epoch,
        canonClaimRef: canonRef, verdictHash: vhash,
        witnesses: [...witnesses.entries()]
          .map(([auditorId, c]) => ({ auditorId, canon: c })),
      });
      this._judgmentWatch.delete(v.claimRef); // assembled once
    }
  }

  _collectSlashEvidence(kind, ev) {
    const subjectYakId = ev.attester || ev.yakmeshNodeId || ev.claimerId;
    const peer = this.mesh?.peers?.get(subjectYakId);
    // Primary: avothHw — the keystore fingerprint verified at handshake
    // via the wormhole binding (recomputed, not merely claimed).
    // Fallback: the subject's DOKO extensions (persistentId-resolved).
    const pid = peer?.identity?.persistentId;
    // hw_fingerprint fallback must come from a node-identity DOKO — a
    // service doc (or a squatted pid) could self-assert any fp.
    const pidDoc = pid ? this.dokoRegistry?.getByPersistentId?.(pid) : null;
    const fp = peer?.identity?.avothHw
      || (pidDoc?.type === DOKOTypes.NODE ? pidDoc.extensions?.hw_fingerprint : null);
    if (!fp) {
      log.warn('slash evidence pending — subject hw_fingerprint unknown', {
        kind, subject: subjectYakId?.slice(0, 24) });
      return;
    }
    let payload = null;
    if (kind === 'equivocation') {
      payload = buildEquivocationEvidence({
        hwFingerprint: fp, pubkey: ev.keystorePubkey,
        assertA: ev.assertA, assertB: ev.assertB });
    } else if (kind === 'badSeal') {
      payload = buildBadSealEvidence({
        hwFingerprint: fp, pubkey: ev.claimAssert.pubkey,
        assertion: ev.claimAssert, leafBytes: Buffer.from(ev.leaf, 'hex') });
    } else if (kind === 'judgment') {
      // Subject keystore pubkey comes from the claim's own
      // self-assertion — the identity proof rides the claim, never
      // a supplied label.
      const subjectPk = this.claimLedger?.epochs?.get(ev.epoch)
        ?.get(subjectYakId)?.claimAssert?.pubkey;
      // Witnesses need resolvable fingerprints too — avothHw is the
      // wormhole-verified binding from handshake.
      const witnesses = ev.witnesses
        .map(w => ({
          hwFingerprint: this.mesh?.peers?.get(w.auditorId)?.identity?.avothHw,
          pubkey: w.canon.pubkey, assertion: w.canon }))
        .filter(w => w.hwFingerprint);
      if (!subjectPk || witnesses.length < JUDGMENT_QUORUM) {
        log.warn('judgment evidence pending — subject pubkey or witness fp unknown', {
          claimRef: ev.canonClaimRef?.slice(0, 16), resolved: witnesses.length });
        return;
      }
      payload = buildJudgmentEvidence({
        subjectHwFingerprint: fp, subjectPubkey: subjectPk,
        claimEpoch: ev.epoch, claimRef: ev.canonClaimRef,
        verdictHash: ev.verdictHash, witnesses });
    }
    if (!payload) return;
    this.pendingSlashEvidence.push(payload);
    if (this.pendingSlashEvidence.length > 256) this.pendingSlashEvidence.shift();
    log.error('slash evidence assembled — pending EvidenceTx', {
      kind, subject: subjectYakId?.slice(0, 24), epoch: ev.assertA?.epoch || ev.epoch });
    this._dumpSlashEvidence(kind, payload);
  }

  /**
   * Drop a verified evidence artifact for yakcoind's sweep —
   * serde-shaped JSON in the shared runtime dir, tmp+rename atomic so
   * the daemon never reads a torn file.
   */
  _dumpSlashEvidence(kind, payload) {
    try {
      const serde = evidenceToSerdeJson(payload);
      if (!serde) return;
      const dir = join(process.env.XDG_RUNTIME_DIR || '/tmp', 'yakmesh', 'evidence');
      mkdirSync(dir, { recursive: true });
      const name = `evidence-${Date.now()}-${kind}-${Math.random().toString(16).slice(2, 8)}`;
      const tmp = join(dir, `.${name}.tmp`);
      writeFileSync(tmp, JSON.stringify(serde));
      renameSync(tmp, join(dir, `${name}.json`));
    } catch (e) {
      log.warn('slash evidence dump failed (queue still holds it)', { error: e.message });
    }
  }

  /**
   * Settlement handoff to yakcoind — the epoch's witnessed claim set in
   * SettlementInput wire form (yakcoin settlement.rs). Written once the
   * epoch's attestation window has frozen: claims witnessed during E,
   * attestations collected during E+1, frozen at the E+2 boundary — the
   * caller passes closedEpoch-1. Same tmp+rename transport as the
   * evidence drop; yakcoind consumes files and renames them .done.
   * Pruned at the 64-epoch claim horizon — these are settlement inputs,
   * not archives; the durable payout record is yakcoind's output.
   */
  _dumpSettlementInputs(epoch) {
    try {
      const dir = join(process.env.XDG_RUNTIME_DIR || '/tmp', 'yakmesh', 'settlement');
      mkdirSync(dir, { recursive: true });
      const { claims, audits } = this.claimSettlementInputs(epoch);
      const tmp = join(dir, `.epoch-${epoch}.tmp`);
      // producer_id — the keystore-bound canonical id of the node
      // emitting this drop. Settlement pays ordering shares per
      // eligible claim (order-units, not a percentage); absent → no
      // ordering credit this epoch.
      const producer_id = this._canonicalNodeId || null;
      writeFileSync(tmp, JSON.stringify({
        epoch, claims, audits,
        ...(producer_id ? { producer_id } : {}),
      }));
      renameSync(tmp, join(dir, `epoch-${epoch}.json`));
      const floor = epoch - 64;
      for (const f of readdirSync(dir)) {
        const m = /^epoch-(\d+)\.json(?:\.done)?$/.exec(f);
        if (m && parseInt(m[1], 10) < floor) rmSync(join(dir, f), { force: true });
      }
    } catch (e) {
      log.warn('settlement drop failed', { epoch, error: e.message });
    }
  }

  _initACT() {
    // Wire JHILKE ACT state events → gossip broadcast
    if (this.mesh?.jhilke) {
      this.mesh.jhilke.on('act:state', (stateData) => {
        if (this.gossip) {
          this.gossip.spreadRumor('act:state', {
            ...stateData,
            nodeId: this.identity.identity.nodeId,
          });
        }
        // Operator visibility — the state machine ran silently for its
        // entire Windows-era life; the 2026-12-03 round could not confirm
        // quorum formation from outside. SWITCH = all peers ready, the
        // round is coordinated and awaits only the epoch boundary. Deduped
        // round-scoped: the tick re-emits states every 30s for gossip.
        if (stateData?.state === 'SWITCH' && this._actSwitchNoted !== stateData.targetEpoch) {
          this._actSwitchNoted = stateData.targetEpoch;
          // ATTESTATION: the armed round itself is witnessed mesh fact —
          // seal the quorum evidence into the trail.
          this._sealRoundArmedArtifact(stateData.targetEpoch).catch(err =>
            log.error('ATTEST: round-armed seal failed', { error: err.message, targetEpoch: stateData.targetEpoch }));
          yakosNotes.notifyACTState({
            state: 'ready',
            targetEpoch: stateData.targetEpoch,
          }).catch(() => {});
        }
      });

      // Wire JHILKE act:execute → graceful restart
      this.mesh.jhilke.on('act:execute', (data) => {
        this._actProposed = false;  // round complete — the latch is round-scoped
        yakosJournal.jACT('execute — coordinated transition firing',
          `targetEpoch=${data?.targetEpoch} network=${data?.network ?? '?'}`);
        this._executeACT(data);
      });

      // Wire JHILKE act:abort → release the proposer latch. The 2026-12-02
      // rehearsal: a phantom boot-time proposal consumed the one-shot flag
      // and every legitimate operator proposal was silently dropped for the
      // process's lifetime. The latch prevents CONCURRENT proposals, not
      // future ones — a dead round must never block the network's next one.
      this.mesh.jhilke.on('act:abort', (data) => {
        this._actProposed = false;
        log.warn('ACT: round aborted — proposer latch released', {
          reason: data?.reason,
        });
        yakosJournal.jACT('round aborted — proposer latch released', `reason=${data?.reason ?? '?'}`);
        yakosNotes.notifyACTState({
          state: 'abort',
          targetEpoch: data?.targetEpoch,
          reason: data?.reason,
        }).catch(() => {});
      });
    }

    // If upgrade detected (Phase A), wait for first peer then propose
    if (this._actUpgradeDetected) {
      const onFirstPeer = () => {
        this.mesh.off('peer-registered', onFirstPeer);
        // Delay slightly to let gossip stabilize
        setTimeout(() => this._initiateACTProposal(), 5000);
      };

      // Check if we already have peers
      if (this.mesh?.peers?.size > 0) {
        setTimeout(() => this._initiateACTProposal(), 5000);
      } else {
        this.mesh.on('peer-registered', onFirstPeer);
      }
    }

    // Post-upgrade landing witness — not ACT-specific: manual CLI upgrades
    // land through the same generation marker and witness the same way.
    this._armUpgradeWitness();
  }

  /**
   * Arm the post-upgrade landing witness. Any legitimate deployment
   * mutation carries the supervisor's tree-generation marker; when this
   * boot follows one, the node witnesses its own landing to the mesh
   * exactly once per generation. The rumor is ML-DSA-signed and can only
   * ride the fingerprint-gated mesh — a peer receiving it holds
   * cryptographic proof the sender runs the same codebase.
   */
  _armUpgradeWitness() {
    if (!this.gossip || !this.mesh) return;
    let marker = null;
    try {
      marker = JSON.parse(readFileSync(
        join(import.meta.dirname, '..', 'tree-generation.json'), 'utf8'));
    } catch { return; }
    if (!marker?.generation || !marker.at) return;
    if (marker.direction !== 'upgrade' && marker.direction !== 'rollback') return;
    const FRESH_MS = 24 * 60 * 60 * 1000;
    if (Date.now() - marker.at > FRESH_MS) return;   // stale boot artifact
    const witnessFile = join(import.meta.dirname, '..', 'data', 'upgrade-witness.json');
    let last = 0;
    try { last = JSON.parse(readFileSync(witnessFile, 'utf8')).generation || 0; } catch { }
    if (marker.generation <= last) return;           // already witnessed
    const fire = () => {
      if (Date.now() - marker.at > FRESH_MS) return; // first peer may arrive hours in
      const payload = {
        networkName: this.genesisNetwork?.networkName || null,
        networkId: this.genesisNetwork?.networkId || null,
        generation: marker.generation,
        direction: marker.direction,
        packageHash: marker.packageHash || null,
        epoch: getCanonicalEpoch(),
        persistentId: this.identity?.getPersistentId?.() || null,
        nodeId: this.identity?.identity?.nodeId || null,
        landedAt: marker.at,
      };
      this.gossip.spreadRumor('upgrade:landed', payload);
      log.warn('UPGRADE: landing witnessed to mesh', {
        network: payload.networkName, generation: payload.generation,
        direction: payload.direction, epoch: payload.epoch,
      });
      try {
        writeFileSync(witnessFile, JSON.stringify({
          generation: marker.generation, witnessedAt: Date.now(),
          networkId: payload.networkId,
        }));
      } catch (e) { log.warn('UPGRADE: witness record write failed', { error: e.message }); }
      // BATO — seal the trail artifact: the portable proof this node went
      // here. Rides the witness latch, so exactly once per generation; a
      // seal failure must never break the witness, but must never be silent
      // either — the trail artifact is the returning peer's lifeline.
      this._sealTrailArtifact(payload).catch(err =>
        log.error('BATO: trail artifact seal failed', { error: err.message, generation: payload.generation }));
    };
    if (this.mesh.peers?.size > 0) {
      setTimeout(fire, 5000);   // let gossip stabilize — same contract as ACT boot
    } else {
      const onFirstPeer = () => {
        this.mesh.off('peer-registered', onFirstPeer);
        setTimeout(fire, 5000);
      };
      this.mesh.on('peer-registered', onFirstPeer);
    }
  }

  /**
   * Seal a BATO trail artifact for this transition — the portable
   * networkName:BuildHash:Epoch:Seal proof that answers a stranded peer's
   * "where did they go". Hourglass-signed (one signature per epoch IS the
   * proof of when), YPC-27-enveloped under its own domain, journaled to
   * data/trail-artifacts.jsonl — local provenance first; publication
   * transport is a separate design decision.
   */
  /**
   * Seal the operator-consent attestation — the sovereign act crystallized.
   * Binds packageHash of the accepted offer: cold-boot verification reads
   * the trail and refuses staged bytes that do not match this binding.
   */
  async _sealConsentArtifact(targetEpoch) {
    if (!await avothBridge.isAvailable()) {
      log.warn('ATTEST: pq-bridge unavailable — consent attestation deferred', { targetEpoch });
      return;
    }
    const offer = this._acceptedUpgrade || this._pendingUpgradeOffer || {};
    if (!offer.packageHash) {
      log.warn('ATTEST: no package binding on the offer — consent attestation skipped', { targetEpoch });
      return;
    }
    const artifact = await createAttestationArtifact('upgrade:consent', {
      artifactType: 'upgrade:consent',
      targetEpoch,
      packageHash: offer.packageHash,
      newCodeHash: offer.newCodeHash || '0'.repeat(64),
      consentedAt: new Date().toISOString(),
      persistentId: this.identity.getPersistentId?.() || null,
      nodeId: this.identity.identity.nodeId,
    }, async (message) => {
      const sig = await avothBridge.hourglassSign(message);
      return sig ? { signature: sig.signature, commitments: sig.commitments } : null;
    });
    try {
      appendFileSync(join(import.meta.dirname, '..', 'data', 'trail-artifacts.jsonl'),
        JSON.stringify(artifact) + '\n');
      log.warn('ATTEST: operator consent sealed into trail', {
        targetEpoch, binding: offer.packageHash.slice(0, 16) + '…',
      });
    } catch (e) { log.error('ATTEST: trail journal append failed', { error: e.message }); }
  }

  /**
   * Seal the round-armed attestation — the quorum evidence, recorded as what
   * it was: which peers consented, the delivered window, the exact target.
   */
  async _sealRoundArmedArtifact(targetEpoch) {
    if (!await avothBridge.isAvailable()) return;
    const offer = this._acceptedUpgrade || this._pendingUpgradeOffer || {};
    if (!offer.packageHash) return;
    const peers = [...(this.mesh?.jhilke?._actPeerStates?.keys() || [])];
    const artifact = await createAttestationArtifact('upgrade:round-armed', {
      artifactType: 'upgrade:round-armed',
      targetEpoch,
      packageHash: offer.packageHash,
      consentingPeers: peers,
      consentCloseMs: this._pendingACTProposal?.consentCloseMs ?? 0,
      armedAt: new Date().toISOString(),
      persistentId: this.identity.getPersistentId?.() || null,
      nodeId: this.identity.identity.nodeId,
    }, async (message) => {
      const sig = await avothBridge.hourglassSign(message);
      return sig ? { signature: sig.signature, commitments: sig.commitments } : null;
    });
    try {
      appendFileSync(join(import.meta.dirname, '..', 'data', 'trail-artifacts.jsonl'),
        JSON.stringify(artifact) + '\n');
      log.warn('ATTEST: round-armed sealed into trail', {
        targetEpoch, quorum: peers.length,
      });
    } catch (e) { log.error('ATTEST: trail journal append failed', { error: e.message }); }
  }

  async _sealTrailArtifact(witnessPayload) {
    if (!witnessPayload?.networkName || !witnessPayload?.generation) return;
    if (!await avothBridge.isAvailable()) {
      log.warn('BATO: pq-bridge unavailable — trail artifact deferred', { generation: witnessPayload.generation });
      return;
    }
    const artifact = await createTrailArtifact({
      networkName: witnessPayload.networkName,
      buildHash: this.oracle?.selfHash || null,
      generation: witnessPayload.generation,
      epoch: witnessPayload.epoch,
      direction: witnessPayload.direction,
      // ISO string per the artifact contract — marker.at is epoch-ms
      // numeric, and the strict structure validation rightly refuses it.
      landedAt: new Date(witnessPayload.landedAt).toISOString(),
      persistentId: witnessPayload.persistentId,
      nodeId: witnessPayload.nodeId,
    }, async (message) => {
      const sig = await avothBridge.hourglassSign(message);
      return sig ? { signature: sig.signature, commitments: sig.commitments } : null;
    });
    const journalPath = join(import.meta.dirname, '..', 'data', 'trail-artifacts.jsonl');
    // Journal the artifact exactly as sealed — the envelope is a strict
    // document: any additional key is a KEY_SET_MISMATCH at verification
    // (measured 2026-12-05 audit: a journal-time sealedAt wrapper key
    // invalidated the first two live artifacts structurally). Timing
    // provenance rides inside the document as landedAt; the journal's
    // append order carries the rest.
    appendFileSync(journalPath, JSON.stringify(artifact) + '\n');
    log.warn('BATO: trail artifact sealed', {
      network: artifact.networkName, generation: artifact.generation,
      epoch: artifact.epoch, direction: artifact.direction,
    });
  }

  /**
   * Witness a peer's post-upgrade landing. The rumor could only have
   * ridden this mesh if the sender's codebase fingerprint equals ours —
   * the transport IS the same-files proof. The signed witness is
   * persisted verbatim so the mesh's collective landing is a durable,
   * auditable record rather than ephemeral chatter.
   */
  _handleUpgradeLanded(data, origin) {
    if (!data || origin === this.identity.identity.nodeId) return;
    if (!data.generation || !data.networkId) return;
    if (!this._landedPeers) this._landedPeers = new Map();
    const key = data.persistentId || origin;
    this._landedPeers.set(key, { ...data, origin, witnessedAt: Date.now() });
    log.info('UPGRADE: peer landing witnessed', {
      peer: peerTag(origin), network: data.networkName,
      generation: data.generation, direction: data.direction,
    });
    try {
      appendFileSync(join(import.meta.dirname, '..', 'data', 'upgrade-witnesses.jsonl'),
        JSON.stringify({ ...data, origin, witnessedAt: new Date().toISOString() }) + '\n');
    } catch (e) { log.warn('UPGRADE: witness journal append failed', { error: e.message }); }
  }

  /**
   * Initiate ACT proposal (this node is the proposer — it detected the upgrade).
   * Computes target epoch from AGUWA propagation model and gossips proposal.
   */
  _initiateACTProposal(epochsAhead = null) {
    if (!this.genesisNetwork || !this.gossip) return;
    if (this._actProposed) return; // Already proposed
    this._actProposed = true;

    // Compute target epoch — operator override (rehearsal/emergency) or
    // AGUWA propagation model (Phase F)
    const epochBuffer = Number.isFinite(epochsAhead) ? epochsAhead : aguwa.getACTEpochBuffer();
    const targetEpoch = getCanonicalEpoch() + epochBuffer;

    // Create proposal via GenesisNetworkV2
    const proposal = this.genesisNetwork.proposeACT(targetEpoch);

    // Deterministic consent window — delivered, never assumed. The close is
    // derived from quantities every peer computes identically: the target
    // epoch's canonical start minus the lead the state machine needs
    // (PREPARE minimum + SWITCH delay + two propagation-grace ticks at the
    // 30s chirp cadence). Peers settle on THIS value — the window is an
    // agreeable instant delivered in the proposal, not a local constant.
    const leadMs = (JHILKE_CONFIG.actPrepareMinTicks + JHILKE_CONFIG.actSwitchDelayTicks + 2) * 30000;
    let consentCloseMs = getCanonicalEpochStartTime(targetEpoch) - leadMs;
    if (consentCloseMs <= Date.now()) {
      // epochBuffer 0 targets the CURRENT epoch — its canonical start is
      // already past, so the anchored close is born expired and the round
      // aborts within minutes (observed live, round-27 2026-12-06). Immediate
      // rounds anchor to the announce instant instead: the close still rides
      // the signed proposal (delivered, never assumed) and the window is the
      // quorum-formation budget — human-scale by design, not a tick accident.
      consentCloseMs = Date.now() + Math.max(leadMs, JHILKE_CONFIG.actReadyTimeoutTicks * 30000);
    }
    proposal.consentCloseMs = consentCloseMs;
    proposal.consentWindowLeadMs = leadMs;
    // The round's package binding rides the proposal too — the transfer gate
    // keys on it (round-31 live proof: without this field the wiring read
    // undefined, every round degraded to package-free, and PREPARE sailed
    // past an incomplete transfer). Sourced from the announcer's own signed
    // offer — the same object peers verify independently, so the binding is
    // consistent mesh-wide by construction.
    proposal.packageHash = this._announcedOffer?.packageHash
      ?? this._acceptedUpgrade?.packageHash ?? null;

    // The proposer's own proposal is its pending proposal too — the
    // self-consent path below threads the delivered window into beginACT
    // through the same channel as every receiving peer.
    this._pendingACTProposal = proposal;
    (this._proposalOrigins ??= new Map()).set(proposal.targetEpoch, this.identity.identity.nodeId);

    // Gossip the proposal
    this.gossip.spreadRumor('act:proposal', proposal);

    log.info('ACT: Proposal gossipped to mesh', {
      targetEpoch,
      epochBuffer,
      currentEpoch: getCanonicalEpoch(),
    });

    // The proposer consents its own proposal — initiating the epoch IS
    // the coordinator's vote. Without this the proposer's JHILKE state
    // machine never arms and it alone misses the transition.
    this._consentACT(targetEpoch, 'accept');
  }

  /**
   * Handle incoming ACT proposal from another node.
   * @param {Object} data - Proposal payload from act:proposal gossip
   * @param {string} origin - Proposer's nodeId
   */
  _handleACTProposal(data, origin) {
    if (origin === this.identity.identity.nodeId) return; // Ignore own proposals

    log.info('ACT: Proposal received from peer', {
      proposer: peerTag(origin),
      targetEpoch: data.targetEpoch,
      proposerNetwork: data.proposerName,
    });

    this._pendingACTProposal = data;
    (this._proposalOrigins ??= new Map()).set(data.targetEpoch, origin);

    // Consent requires the operator's explicit acceptance of the matching
    // upgrade offer — never passive, never inferred. If the operator already
    // accepted, consent fires immediately; otherwise it waits for the
    // deliberate act. Rejected offers never reach _pendingUpgradeOffer (the
    // rejection memory drops them upstream), so acceptance here always means
    // an un-rejected operator decision.
    // Sovereignty invariant (2026-12-06): the YAKMESH_ACT_AUTO_CONSENT env
    // path is deliberately GONE — scripted consent is not consent. Only a
    // prior operator acceptance of the matching offer consents here.
    if (this._acceptedUpgrade) {
      this._consentACT(data.targetEpoch, 'accept');
    } else {
      log.info('ACT: proposal held — awaiting operator acceptance of the matching upgrade offer', {
        targetEpoch: data.targetEpoch,
      });
      // Pull-repair (round-29 gap): a held proposal with no matching offer in
      // hand means the single-emission offer rumor missed us. Do not wait
      // passively — ask the proposer directly. Once per round per node; the
      // proposer's response is a re-gossip, deduped cheaply everywhere else.
      if (!this._pendingUpgradeOffer && !this._acceptedUpgrade
          && this._offerRequestSentFor !== data.targetEpoch) {
        this._offerRequestSentFor = data.targetEpoch;
        this.gossip.spreadRumor('upgrade:offer-request', {
          targetEpoch: data.targetEpoch,
          requester: this.identity.identity.nodeId,
          proposer: origin,
        });
        log.warn('UPDATE: offer missing for held ACT proposal — requesting re-announce', {
          targetEpoch: data.targetEpoch, proposer: peerTag(origin),
        });
      }
    }
  }

  /**
   * Handle a signed upgrade announcement gossiped on 'upgrade:proposal'.
   * This is the trusted-landmark notification layer: a high-trust node
   * announces that a new network (newCodeHash → new fingerprint) exists.
   * The operator decides — nothing auto-installs.
   *
   * Gates, in order:
   *  1. Not our own announcement
   *  2. Announcer trust — operator-pinned list (updates.trustedAnnouncers)
   *     OR KARMA >= AWAKENED(2). Small meshes rely on the pin list.
   *  3. Hourglass signature — verified via pq-bridge when available;
   *     unsigned/unverifiable offers are stored flagged, not rejected
   *     (bridge-less nodes can still see offers — they just can't
   *     cryptographically confirm the announcer signed them).
   */
  async _handleUpgradeProposal(data, origin) {
    if (!data || origin === this.identity.identity.nodeId) return;

    // 2. Announcer trust gate — pinned by persistentId (the 162T
    // hardware-bound identity, constant across code upgrades), NOT
    // nodeId which is derived per-network and changes every build.
    const announcerPid = this.mesh?.peers?.get(origin)?.identity?.persistentId
      || data.announcerPersistentId || null;
    const pinned = announcerPid &&
      (this.config.updates?.trustedAnnouncers || []).includes(announcerPid);
    const trustLvl = this.karmaModel?.getTrustLevel?.(origin) ?? 0;
    if (!pinned && trustLvl < 2) {
      log.warn('UPDATE: proposal dropped — announcer not trusted', {
        proposer: peerTag(origin), trustLvl, pinned,
      });
      return;
    }

    // 3. Signature verification (Hourglass OTS via pq-bridge)
    let signatureValid = null; // null = unverifiable here
    if (data.signature && await avothBridge.isAvailable()) {
      signatureValid = await avothBridge
        .hourglassVerify(this._canonicalUpgradeProposal(data), data.signature, data.sigCommitments)
        .then(r => r.valid).catch(() => false);
      if (!signatureValid) {
        log.warn('UPDATE: proposal with INVALID hourglass signature', {
          proposer: peerTag(origin),
        });
      }
    }

    let proposalAccepted = true;
    try {
      proposalAccepted =
        this.genesisNetwork?.receiveUpgradeProposal?.(data) !== false;
    } catch (err) {
      proposalAccepted = false;
      log.error('UPDATE: proposal processing failed', { error: err.message });
    }
    if (!proposalAccepted) return;

    // Rejection memory — an operator who rejected this exact offer has
    // closed its window. A re-gossiped duplicate must not re-prompt:
    // reject is terminal, not a snooze. (Abstain, by contrast, keeps the
    // door open deliberately.)
    const offerKey = data.packageHash || data.newCodeHash || data.changelog;
    if (offerKey && this._acceptedOffers?.has(offerKey)) {
      return; // already consented — terminal, not a re-prompt
    }
    if (offerKey && this._rejectedOffers?.has(offerKey)) {
      log.info('UPDATE: offer already rejected by operator — not re-surfacing', {
        proposer: peerTag(origin),
      });
      return;
    }

    // Supersession at the accept pipeline (operator doctrine 2026-12-06):
    // when a new offer arrives from the SAME announcer, their previous round
    // is dead by definition — the accept pipeline must know this, not wait
    // for the state machine to discover it at consent time. Three stale
    // artifacts die here, exactly keyed to the superseded round only:
    //   1. the pending offer — the newer offer replaces it below;
    //   2. the live acceptance binding — consent is round-bound, so an
    //      acceptance of the dead round must never fire for any other round;
    //      sovereignty note: consent does NOT transfer to the new offer —
    //      the operator deliberately re-acts on its own note;
    //   3. the in-flight ACT round — if the state machine is occupied by
    //      this announcer's earlier round, it is abandoned now, not when
    //      the next beginACT collides with it.
    // Same-key re-gossips are duplicates, not supersessions — nothing resets.
    const newKey = data.packageHash || data.newCodeHash || data.changelog;
    const pendingKey = this._pendingUpgradeOffer
      ? (this._pendingUpgradeOffer.packageHash || this._pendingUpgradeOffer.newCodeHash || this._pendingUpgradeOffer.changelog)
      : null;
    const acceptedKey = this._acceptedUpgrade
      ? (this._acceptedUpgrade.packageHash || this._acceptedUpgrade.newCodeHash || this._acceptedUpgrade.changelog)
      : null;
    // Guard shape: a re-gossiped duplicate of the live round's own offer
    // (same key) is never a supersession — otherwise the 90s re-gossip
    // cadence would reset the in-flight round every cycle. Supersession
    // requires the new key to DIFFER from the artifact it replaces.
    const sameAsPending = pendingKey !== null && pendingKey === newKey;
    const sameAsAccepted = acceptedKey !== null && acceptedKey === newKey;
    const jlive = this.mesh?.jhilke;
    const actFromSameProposer = !!(jlive?._actState
      && this._proposalOrigins?.get(jlive._actTargetEpoch) === origin);
    const sameAsActiveRound = !!(jlive?._actPackageHash && jlive._actPackageHash === newKey);
    const isSupersession = !!newKey && !sameAsPending && !sameAsAccepted && !sameAsActiveRound
      && ((pendingKey !== null && this._pendingUpgradeOffer?.announcer === origin)
        || (acceptedKey !== null && this._acceptedUpgrade?.announcer === origin)
        || actFromSameProposer);
    if (isSupersession) {
      if (!sameAsPending && pendingKey !== null && this._pendingUpgradeOffer?.announcer === origin) {
        log.warn('UPDATE: pending offer superseded by newer offer from same announcer', {
          proposer: peerTag(origin),
        });
        this._pendingUpgradeOffer = null;
      }
      if (!sameAsAccepted && acceptedKey !== null && this._acceptedUpgrade?.announcer === origin) {
        log.warn('UPDATE: acceptance of superseded round disregarded — operator re-consents on the live round', {
          proposer: peerTag(origin),
        });
        this._acceptedUpgrade = null;
      }
      if (actFromSameProposer) {
        jlive.abandonACT(`superseded by newer offer from ${peerTag(origin)}`);
      }
    }

    this._pendingUpgradeOffer = {
      ...data,
      announcer: origin,
      announcerPersistentId: announcerPid,
      announcerPinned: pinned,
      announcerTrust: trustLvl,
      signatureValid,
      receivedAt: Date.now(),
    };

    log.warn('UPDATE: offer received — operator opt-in required (/api/update)', {
      proposer: peerTag(origin),
      newNetwork: data.newCodeHash ? undefined : undefined,
      changelog: data.changelog?.slice?.(0, 80),
      signatureValid,
      trusted: pinned || trustLvl >= 2,
    });

    this._surfaceUpgradeOffer();
  }

  /**
   * Surface a pending upgrade offer to the operator. Renders the
   * GenesisNetworkV2 decision box to the console and arms a stdin Y/N
   * reader when attached to a TTY. Headless nodes answer via
   * POST /api/update/accept|decline (loopback only) — same opt-in gate.
   */
  _surfaceUpgradeOffer() {
    const offer = this._pendingUpgradeOffer;
    if (!offer) return;

    let promptText = null;
    try {
      const fp = new NetworkIdentity(offer.newCodeHash).fingerprint;
      promptText = this.genesisNetwork?.generateUpgradePrompt?.(fp)?.prompt || null;
    } catch { /* fall through to minimal box */ }

    const box = promptText || [
      '╔══════════════════════════════════════════════════════════════╗',
      '║            NETWORK UPGRADE DECISION REQUIRED                 ║',
      '╠══════════════════════════════════════════════════════════════╣',
      `║  From: ${String(offer.announcer || '?').padEnd(52)}║`,
      `║  Changelog: ${String(offer.changelog || '').slice(0, 47).padEnd(47)}║`,
      `║  Signature: ${(offer.signatureValid === true ? 'VERIFIED' : offer.signatureValid === false ? 'INVALID' : 'unverifiable (bridge down)').padEnd(47)}║`,
      `║  Announcer: ${(offer.announcerPinned ? 'PINNED' : `KARMA trust ${offer.announcerTrust?.level ?? offer.announcerTrust}`).padEnd(47)}║`,
      '╠══════════════════════════════════════════════════════════════╣',
      '║  [Y] Accept  — download new code, join new network             ║',
      '║  [A] Abstain — stay for now; offer stays open                  ║',
      '║  [N] Reject  — refuse outright; window closes                  ║',
      '╚══════════════════════════════════════════════════════════════╝',
    ].join('\n');

    process.stdout.write(`\n${box}\n`);

    // yakos-notes: the console box dies unseen in the journal under
    // systemd — the operator-visible surface is the notification daemon,
    // where consent is a clickable act rather than a documented curl.
    // Fire-and-forget, no-op on hosts without yaknotes (foreign nodes
    // keep the console/API path — degraded, legible, never punished).
    yakosNotes.notifyUpgradeOffer(offer, {
      apiPort: this.config.network?.httpPort || 3080,
    }).catch(() => { });

    {
      const key = offer.packageHash || offer.newCodeHash || '';
      // Sovereignty invariant (2026-12-06): the stdin reader is deliberately
      // GONE — a pipe is not a person. Consent exists only as a round-bound
      // POST: the clickable note carries the key, and a hand-typed curl must
      // carry it too — the actor proves they know WHAT they consent to.
      process.stdout.write(
        `Accept via: curl -X POST -H 'Content-Type: application/json' ` +
        `-d '{"offerKey":"${key}"}' http://localhost:3080/api/update/accept\n` +
        `         (decline: /api/update/decline — same key)\n`);
    }
  }

  /**
   * Canonical string form of an upgrade proposal — what the Hourglass
   * signature covers. Fixed key order; both sides derive it identically.
   */
  _canonicalUpgradeProposal(p) {
    return JSON.stringify({
      newCodeHash: p.newCodeHash || null,
      changelog: p.changelog || '',
      effectiveTime: p.effectiveTime || null,
      sourceUrl: p.sourceUrl || null,
      epoch: p.epoch ?? null,
      packageHash: p.packageHash || null,
      packageSize: p.packageSize || null,
    });
  }

  /**
   * Consent to an ACT proposal.
   * @param {number} targetEpoch
   * @param {'accept'|'abstain'|'reject'} vote - JHILKE ternary vote
   */
  _consentACT(targetEpoch, vote) {
    // Abstain is the trit's epistemic middle — "still finding out", NOT a
    // terminal decision. It must not consume the one-shot latch: the
    // consent registry is keyed per-peer last-write-wins, so a later
    // accept/reject legitimately supersedes it (late consent is still
    // consent). Once a terminal vote lands, nothing further gossips.
    if (this._actConsented) return;
    // Consent after the delivered window closed is consent into a void: the
    // round is dead or dying (the abort fires AT close), the vote can never
    // join quorum — yet it would still seal an attestation artifact into the
    // trail for a round that never armed (observed live, round-27). Refuse
    // loudly at the funnel so every path — console, API, future — is guarded.
    const closeMs = this._pendingACTProposal?.consentCloseMs ?? null;
    if (closeMs && Date.now() > closeMs) {
      log.warn('ACT: consent REFUSED — the delivered window closed; the round is dead. Await a new proposal.', {
        targetEpoch, closedAt: new Date(closeMs).toISOString(), vote,
      });
      return;
    }
    const terminal = vote === 'accept' || vote === 'reject';
    if (terminal) this._actConsented = true;

    // Carry our verification verdict + the signer's commitments so the
    // coordinator sees whether voters could verify the proposal, and so
    // nodes that missed the upgrade:proposal rumor still receive the
    // commitment set needed to verify it themselves.
    const offer = this._acceptedUpgrade || this._pendingUpgradeOffer;
    const consent = {
      vote,
      targetEpoch,
      nodeId: this.identity.identity.nodeId,
      fingerprint: this.genesisNetwork?.fingerprint,
      signatureValid: offer?.signatureValid ?? null,
      sigCommitments: offer?.sigCommitments ?? null,
    };

    // Gossip consent
    this.gossip.spreadRumor('act:consent', consent);

    log.info('ACT: Consent sent', { vote, targetEpoch });

    // ATTESTATION (2026-12-05 design): the operator's accept is a witnessed
    // sovereign act — it must be RECORDED as what it was, not evaporate with
    // the process. Sealed here, journaled to the trail, verifiable at cold
    // boot: the packageHash binding is what the power-off-window trojan
    // cannot match and cannot forge.
    if (vote === 'accept') {
      this._sealConsentArtifact(targetEpoch).catch(err =>
        log.error('ATTEST: consent seal failed', { error: err.message, targetEpoch }));
    }

    // If accepted, start JHILKE state machine
    if (vote === 'accept' && this.mesh?.jhilke) {
      const epochBuffer = aguwa.getACTEpochBuffer();
      // The delivered window rides into the state machine — peers settle on
      // the same consent close, so the quorum decision is mesh-wide agreement
      // rather than local assumption. Proposals predating window delivery
      // degrade to the tick-count watchdog inside jhilke.
      const consentCloseMs = this._pendingACTProposal?.consentCloseMs ?? null;
      // Transfer gate wiring: the round's package declares completion when the
      // verified staging on disk binds THIS round's hash — the predicate reads
      // disk truth (written only after byte-exact sha3 verification in the
      // transfer machinery), so it survives restarts and cannot be faked by
      // in-memory optimism. Rounds without a package pass null — no gate.
      const roundPackageHash = this._pendingACTProposal?.packageHash ?? null;
      const transferComplete = () => {
        if (!roundPackageHash) return true;
        // Byte truth, not metadata truth (round-31: offer.json exists from
        // the first slice — existence checks pass vacuously mid-transfer).
        // The declaration of completion IS the bytes: the staged zip hashes
        // to the round's binding only when every slice has landed and the
        // transfer machinery's own sha3 verification has passed — a partial
        // file hashes wrong, which fails safe (the gate holds). ~100ms per
        // tick for a release-size package, only during PREPARE.
        try {
          const stagedZip = join(import.meta.dirname, '..', 'data', 'pending-update', 'package.zip');
          if (!existsSync(stagedZip)) return false;
          return crypto.createHash('sha3-256').update(readFileSync(stagedZip)).digest('hex') === roundPackageHash;
        } catch { return false; }
      };
      // Supersession (operator doctrine 2026-12-06): a new round issued by
      // the same proposer automatically invalidates their in-flight one.
      // Without this a zombie round — e.g. PREPARE held forever on a dead
      // transfer — occupies the state machine and beginACT refuses every
      // subsequent round (live deadlock measured rounds 36→37). Unknown or
      // differing proposers never supersede: one peer cannot wipe another's
      // round, and a round with no recorded origin fails safe (kept).
      const j = this.mesh.jhilke;
      if (j._actState && j._actTargetEpoch !== targetEpoch) {
        const activeProposer = this._proposalOrigins?.get(j._actTargetEpoch) ?? null;
        const newProposer = this._proposalOrigins?.get(targetEpoch) ?? null;
        if (activeProposer && newProposer && activeProposer === newProposer) {
          j.abandonACT(`superseded by ${peerTag(newProposer)} round ${targetEpoch}`);
        } else {
          log.warn('ACT: new round held — in-flight round belongs to a different or unknown proposer', {
            activeTarget: j._actTargetEpoch, newTarget: targetEpoch,
          });
        }
      }
      j.beginACT(targetEpoch, epochBuffer, consentCloseMs, {
        packageHash: roundPackageHash,
        transferComplete,
      });
    }
  }

  /**
   * Handle ACT consent from a peer.
   * @param {Object} data - Consent payload
   * @param {string} origin - Peer's nodeId
   */
  _handleACTConsent(data, origin) {
    if (origin === this.identity.identity.nodeId) return;

    // Register consent in GenesisNetworkV2
    this.genesisNetwork?.handleACTConsent(origin, data);

    log.info('ACT: Peer consent received', {
      peer: peerTag(origin),
      vote: data.vote,
      targetEpoch: data.targetEpoch,
      signatureValid: data.signatureValid ?? null,
    });
  }

  /**
   * Handle ACT state gossip from a peer (PREPARE/READY/SWITCH).
   * Forwards to JHILKE state machine for coordination.
   * @param {Object} data - { state, targetEpoch, nodeId }
   * @param {string} origin - Peer's nodeId
   */
  _handleACTStateGossip(data, origin) {
    if (origin === this.identity.identity.nodeId) return;

    // Forward to JHILKE state machine
    this.mesh?.jhilke?.handleACTState(origin, data);
  }

  /**
   * Execute ACT — graceful coordinated restart.
   * Called by JHILKE state machine when SWITCH terminal state is reached
   * at the target epoch boundary with sufficient AGUWA orderParameter.
   *
   * Sequence: stop JHILKE → close ANNEX → flush PRAHARI → close WS →
   *           write act-restart.json → process.exit(0)
   *
   * NO special WS close codes. Standard 1000/1001 only.
   * Peers reconnect via existing logic and re-verify via GenesisNetworkV2.
   * @param {Object} data - { targetEpoch }
   */
  async _executeACT(data) {
    log.warn('ACT: ═══ EXECUTING COORDINATED TRANSITION ═══', {
      targetEpoch: data.targetEpoch,
      currentEpoch: getCanonicalEpoch(),
      orderParameter: aguwa.orderParameter().toFixed(3),
    });

    // Safety: if we consented to an offer carrying a package but never
    // finished fetching it, do NOT exit — the supervisor would find no
    // staged zip and we'd respawn on the old network, alone.
    const stagedZip = join(import.meta.dirname, '..', 'data', 'pending-update', 'package.zip');
    if (this._acceptedUpgrade?.packageHash && !existsSync(stagedZip)) {
      log.error('ACT: aborting execute — consented package not staged yet', {
        hash: this._acceptedUpgrade.packageHash.slice(0, 16),
      });
      return;
    }

    // Write act-restart marker so the next startup knows this was an ACT restart
    const restartMarker = {
      actVersion: 1,
      targetEpoch: data.targetEpoch,
      executedAt: new Date().toISOString(),
      previousHash: this._actManifestHash || null,
      newHash: this.oracle?.selfHash || null,
    };

    const markerPath = join(import.meta.dirname, '..', 'data', 'act-restart.json');
    writeFileSync(markerPath, JSON.stringify(restartMarker, null, 2));
    log.info('ACT: Restart marker written to data/act-restart.json');

    // Graceful shutdown sequence
    await this.stop();

    log.info('ACT: ═══ TRANSITION COMPLETE — exiting for restart ═══');
    process.exit(0);
  }

  async stop() {
    log.info('\n🛑 Stopping Yakmesh Node...');

    this.adapter?.stopSync();
    this.timeSource?.stop();  // Stop time source monitoring
    await stopTimeApi().catch(() => { });  // Stop time API server
    this.consensus?.stop();  // Stop consensus engine
    this.yurtHub?.stop();  // Stop YURT room gossip
    this.velocityMonitor?.stop?.();  // Stop velocity monitoring
    this.karmaModel?.stopPromotionChecks?.();  // Stop KARMA auto-promotion
    this.nakpakRouter?.cleanupCircuits?.();  // Cleanup NAKPAK circuits
    this.tribhuj?.detach();                  // Stop NPU mirror probes
    this.kommWss?.close();  // Close KOMM WebSocket server
    this.serverDirectory?.stop();  // Stop C2C Lighthouse directory
    // Stop Caddy web server
    if (this.webServer) {
      await this.webServer.stop().catch(() => { });
    }
    // Stop scheduled workloads
    if (this._entropyCheckTimer) clearInterval(this._entropyCheckTimer);
    if (this._peerAssessTimer) clearInterval(this._peerAssessTimer);
    if (this._timeHeartbeatInterval) clearInterval(this._timeHeartbeatInterval);
    if (this._pulseHeartbeatInterval) clearInterval(this._pulseHeartbeatInterval);
    if (this._attestationInterval) clearInterval(this._attestationInterval);
    this.echoStack?.stop();
    if (this._messageCountInterval) clearInterval(this._messageCountInterval);
    if (this._relayExpiryInterval) clearInterval(this._relayExpiryInterval);
    this.yakTun?.destroy();  // UDP underlay socket + wire-B timers
    await accel.scheduler.shutdown();  // Drain compute scheduler queues
    // Annex channels cleaned up by mesh.stop()
    this.gossip?.stop();
    this.replication?.stopSync();

    // Persist DOKO registry
    if (this.dokoRegistry && this._dokoStorePath) {
      try {
        writeFileSync(this._dokoStorePath, JSON.stringify(this.dokoRegistry.export()));
      } catch (e) {
        log.warn(`⚠️  DOKO registry save failed: ${e.message}`);
      }
    }

    // Release the hardware instance lock — only if WE still hold it
    // (a stale-takeover may have replaced the file under us).
    if (this._hwLockPath) {
      try {
        if (parseInt(readFileSync(this._hwLockPath, 'utf8'), 10) === process.pid) {
          rmSync(this._hwLockPath, { force: true });
        }
      } catch { /* lock file gone or unreadable — nothing to release */ }
    }

    await this.mesh?.stop();

    if (this.http) {
      this.http.close();
    }

    // Unlock codebase - allow modifications again
    if (this.codebaseLocked) {
      unlockCodebase();
      this.codebaseLocked = false;
    }

    log.info('✓ Yakmesh Node stopped\n');
  }

  /**
   * Initialize the Oracle system
   * NOTE: This is called BEFORE identity initialization so we can 
   * derive the network name from the codebase hash for node identity.
   */
  _initOracle() {
    log.info('🔮 Initializing Oracle System...');

    // Get the singleton oracle instance (computes codebase hash)
    this.oracle = getOracle();

    // Initialize code proof protocol (identity will be set later)
    this.codeProof = new CodeProofProtocol({ identity: null });

    // Initialize consensus engine (identity will be set later)  
    this.consensus = new ConsensusEngine({ identity: null }, {
      minAttestations: this.config.oracle?.minAttestations || 1,
    });

    // Listen for consensus events
    this.consensus.on('consensus', (event) => {
      log.info(`✓ Consensus reached for ${event.contentType}: ${event.contentHash.slice(0, 16)}...`);
    });

    this.consensus.on('conflict-resolved', (event) => {
      log.info(`⚖️ Conflict resolved: ${event.winnerHash.slice(0, 16)}... won`);
    });

    // Note: Raw oracle hash now hidden - use network identity instead
    log.info(`✓ Oracle initialized`);

    // iO Manifest verification — compare deployed file list against current disk state
    this._verifyDeployManifest();

    // Initialize iO-inspired network identity (hash obfuscation)
    this._initGenesisNetwork();
  }

  /**
   * Verify the iO deployment manifest (data/manifest.json) if present.
   * Graceful degradation: no manifest → skip silently.
   * Stale files are handled per YAKMESH_AUTO_PRUNE / YAKMESH_QUARANTINE env vars.
   */
  _verifyDeployManifest() {
    const manifestPath = join(import.meta.dirname, '..', 'data', 'manifest.json');
    let manifest = null;
    try {
      if (existsSync(manifestPath)) {
        manifest = JSON.parse(readFileSync(manifestPath, 'utf-8'));
        log.info(`📋 iO Manifest: loaded (${manifest.fileCount} files, hash=${manifest.codebaseHash})`);
        // Store buildNonce for JHILKE bootstrap key strengthening
        if (manifest.buildNonce) {
          this._buildNonce = manifest.buildNonce;
        }
        // ACT Phase A: Detect code upgrade by comparing manifest hash to live oracle hash.
        // manifest.fullCodebaseHash = hash at build time; oracle.selfHash = hash of code on disk now.
        // If they differ, code was updated since the last build → initiate ACT proposal after mesh connects.
        if (manifest.fullCodebaseHash && this.oracle?.selfHash) {
          if (manifest.fullCodebaseHash !== this.oracle.selfHash) {
            // Phantom-guard (2026-12-02 rehearsal): ANY mismatch fired a
            // boot-time ACT proposal — including pure drift from upgrade
            // leftovers, which consumed the proposer latch for a nonsense
            // epoch and blocked the real one. A legitimate deployment
            // mutation is always preceded by the supervisor's generation
            // marker; drift and tamper never carry one. No fresh marker,
            // no upgrade — the mismatch is alarm surface, not coordination.
            let upgradeEvidence = false;
            try {
              const marker = JSON.parse(readFileSync(
                join(import.meta.dirname, '..', 'tree-generation.json'), 'utf8'));
              upgradeEvidence = marker.at && (Date.now() - marker.at) < 24 * 60 * 60 * 1000;
            } catch { /* no marker — no evidence */ }
            if (upgradeEvidence) {
              this._actUpgradeDetected = true;
              this._actManifestHash = manifest.fullCodebaseHash;
              log.warn('📋 ACT: Code upgrade detected — manifest hash differs, generation marker confirms deployment');
            } else {
              log.warn('📋 manifest/oracle mismatch WITHOUT deployment evidence — drift or tamper, not an upgrade. No ACT proposal will fire; investigate the tree.');
              this._actDriftDetected = true;
              // Surface the alarm where an operator can actually see it —
              // the flag alone was a dead-end nobody reads. Fire-and-forget:
              // foreign hosts no-op inside the module.
              yakosNotes.notifyIntegrityDrift().catch(() => { });
            }
          }
        }
      }
    } catch (err) {
      log.warn(`📋 iO Manifest: failed to load — ${err.message}`);
    }

    // ACT swap marker present but we were launched directly — the staged
    // update can only be applied by the supervisor between process exits.
    const actMarker = join(import.meta.dirname, '..', 'data', 'act-restart.json');
    if (existsSync(actMarker)) {
      log.warn('📋 ACT restart marker present — relaunch via `node scripts/yakmesh-run.js` to apply the staged update');
    }

    const result = this.oracle.verifyManifest(manifest);

    if (result.skipped) {
      log.info('📋 iO Manifest: not present — running in legacy mode (hash everything found)');
      return;
    }

    if (result.valid) {
      log.info(`📋 iO Manifest: ✓ verified (${result.fileCount} files)`);
    } else if (this._actUpgradeDetected) {
      // Missing files on upgrade are expected removals — the manifest
      // describes the previous tree.
      log.info(`📋 iO Manifest: ${result.missing.length} files absent (expected on upgrade — prior manifest)`);
    } else {
      log.warn(`📋 iO Manifest: ${result.missing.length} missing files detected`);
    }

    if (result.unexpected.length > 0) {
      log.info(`📋 iO Manifest: ${result.unexpected.length} files not in manifest`);
      // Upgrade grace: when the loaded manifest describes a previous tree
      // (hash mismatch detected above), new files are code, not tampering —
      // hold for review instead of quarantining them mid-upgrade.
      const staleResult = this.oracle.handleStaleFiles(result.unexpected,
        { grace: this._actUpgradeDetected });
      if (staleResult.mode === 'grace') {
        this._upgradeHeldFiles = staleResult.held;
      } else if (staleResult.handled > 0) {
        log.info(`📋 iO Stale files: ${staleResult.handled} handled (mode=${staleResult.mode})`);
        // Re-verify after pruning to get clean oracle hash
        log.info('📋 iO Manifest: re-computing oracle hash after stale file handling...');
      }
    }
  }

  /**
   * Initialize the iO-inspired Genesis Network Identity
   * This derives a human-readable network name from the oracle hash
   * without ever exposing the raw hash in network communication.
   */
  _initGenesisNetwork() {
    log.info('🌐 Initializing iO Network Identity...');

    // Create GenesisNetworkV2 from the oracle
    this.genesisNetwork = createGenesisNetworkV2(this.oracle);

    // Update consensus engine with network fingerprint for security
    if (this.consensus) {
      this.consensus.networkFingerprint = this.genesisNetwork.fingerprint;
    }

    // Update code proof protocol with fingerprint
    if (this.codeProof) {
      this.codeProof.networkFingerprint = this.genesisNetwork.fingerprint;
    }

    log.debug(`   Network Name: ${this.genesisNetwork.networkName}`);
    log.debug(`   Network ID:   ${this.genesisNetwork.networkId}`);
    log.debug(`   Verify:       "${this.genesisNetwork.verificationPhrase}"`);
    log.info('✓ Genesis Network initialized (iO hash obfuscation active)');
  }

  /**
   * Initialize time source detection
   * Detects precision time sources and configures phase epochs accordingly
   */
  async _initTimeSource() {
    log.info('⏰ Initializing Time Source Detection...');

    // Get or create global time source detector
    // MA-902/S-C1 GPS Time Server on LAN — provides satellite telemetry via SNMP
    this.timeSource = getTimeSourceDetector({
      detectHardware: true,
      checkNtp: true,
      refreshInterval: 60000,  // Re-check every minute
      verbose: false,
      ma902: this.config.mani?.ma902 || {
        host: '192.168.1.30',   // MA-902/S-C1 Gigabit PTP Time Server
        pollInterval: 10000,     // Poll SNMP telemetry every 10s
        enabled: process.env.MA902_ENABLED === 'true' // Disable by default for non-LAN users
      },
    });

    // Perform initial detection
    const results = this.timeSource.detect();

    // Configure phase epochs based on detected time source
    if (results.trustLevel) {
      setTimeSourceConfig(results.trustLevel);
    }

    // Start continuous monitoring (async — initialises MA-902 SNMP session)
    // Bound it: a wedged SNMP/hardware probe must never block boot.
    await Promise.race([
      this.timeSource.start(),
      new Promise((_, rej) => setTimeout(() => rej(new Error('time-source start timeout')), 15_000)),
    ]).catch(err => log.warn('Time source start bounded', { error: err.message }));

    // Log initial detection
    const trustIcons = {
      atomic: '🔬',
      gps: '🛰️',
      ptp: '📡',
      ntp: '🌐',
      unsync: '⚠️',
    };

    log.debug(`   Trust Level: ${trustIcons[results.trustLevel] || '?'} ${results.trustLevel.toUpperCase()}`);
    log.debug(`   Tolerance:   ±${results.phaseTolerance}ms`);
    log.debug(`   Primary:     ${results.primarySource || 'none'}`);

    // Track last known trust level to only log on actual changes
    let lastKnownTrustLevel = results.trustLevel;

    // Listen for trust level changes
    this.timeSource.on('detected', (newResults) => {
      if (newResults.trustLevel !== lastKnownTrustLevel) {
        log.info(`⏰ Time source changed: ${lastKnownTrustLevel.toUpperCase()} → ${newResults.trustLevel.toUpperCase()}`);
        lastKnownTrustLevel = newResults.trustLevel;
        setTimeSourceConfig(newResults.trustLevel);
      }
    });

    log.info('✓ Time Source initialized');
  }

  // =========================================
  // MANI Time Heartbeat Gossip
  // =========================================
  // Broadcasts local time source status via MANTRA gossip so that every
  // mesh peer receives grandmaster-quality timing data even if it only
  // has system-clock NTP.  On the LAN node this carries MA-902 GPS
  // satellite telemetry; on Hostinger (or any peer) the incoming
  // heartbeats populate `this.meshTimeReference` — the best-known
  // atomic/GPS time from the mesh.
  //
  // Public NTP: time.yakmesh.dev (UDP 123 → MA-902 GPS grandmaster)
  // =========================================

  /**
   * Start periodic time heartbeat gossip.
   * Called once after gossip + timeSource are both initialized.
   */
  _startTimeHeartbeat() {
    // Mesh time reference — best peer time we've received via gossip
    this.meshTimeReference = null;

    const HEARTBEAT_INTERVAL = 30_000; // 30 s (matches relay poll cadence)

    const broadcast = () => {
      if (!this.gossip || !this.timeSource) return;

      const status = this.timeSource.getStatus();
      const sats = status.ma902?.satellites || status.satellites || {};
      const locked = status.trustLevel === 'gps' || status.trustLevel === 'atomic';

      // WITNESSED tier: a cardless node that holds a verified k-of-m
      // pulse quorum reports 'witnessed' — elevated above NTP/UNSYNC,
      // never above a real clock it doesn't have.
      const wit = this.witnessedTime?.witnessedState();
      const baseTrust = status.trustLevel;
      const effectiveTrust =
        wit?.eligible && (baseTrust === 'unsync' || baseTrust === 'ntp')
          ? 'witnessed' : baseTrust;

      const heartbeat = {
        // Node identity
        nodeId: this.identity.identity.nodeId,
        nodeName: this.identity.identity.name,
        // Time quality
        trustLevel: effectiveTrust,
        stratum: status.stratum ?? (locked ? 1 : 2),
        accuracy_ms: locked ? 1 : 50,
        phaseTolerance: status.phaseTolerance,
        primarySource: status.primarySource,
        // Satellite telemetry (only meaningful on GPS-backed nodes)
        satellites: {
          visible: sats.visible ?? 0,
          used: sats.used ?? 0,
          tracking: sats.tracking ?? 0,
          constellations: sats.constellations ?? [],
        },
        lock: locked,
        quality: locked ? 'excellent' : 'degraded',
        offset_ns: status.offset ?? 0,
        reference_id: locked ? 'GPS' : 'SYS',
        // MA-902 enrichment (when available)
        ma902: status.ma902 ? {
          host: status.ma902.host,
          locked: status.ma902.locked,
          gpsTime: status.ma902.gpsTimeISO,
          clockDelta: status.ma902.clockDeltaSeconds,
          alarm: status.ma902.alarm,
          quality: status.ma902.qualityIndicator,
        } : null,
        // Public NTP endpoint (resolvable from anywhere on the internet)
        publicNtp: locked ? 'time.yakmesh.dev' : null,
        // Timestamp of this heartbeat (local clock)
        timestamp: aguwa.now(),
        // Witnessed-time evidence — the signature turns this heartbeat
        // into a verifiable stratum-1 time pulse for cardless peers
        witnessedBound: wit?.eligible ? wit.boundMs : null,
      };

      // Signed pulse fields — stratum-1 nodes only (the signature is
      // what makes the pulse count toward a peer's WITNESSED quorum;
      // receivers enforce stratum ≤ 1 themselves)
      const pulseEpoch = Math.floor(heartbeat.timestamp / 30_000);
      heartbeat.pubKey = this.identity.identity.publicKey;
      heartbeat.pulseSig = this.identity.sign(pulsePreimage({
        nodeId: heartbeat.nodeId,
        epoch: pulseEpoch,
        timestamp: heartbeat.timestamp,
        stratum: heartbeat.stratum,
      }));

      this._thbCargoHB = heartbeat; // rides the next entropy chirp to every peer
    };

    // First heartbeat after a short delay (let relay connect)
    setTimeout(broadcast, 5_000);
    // Then every 30 s
    this._timeHeartbeatInterval = setInterval(broadcast, HEARTBEAT_INTERVAL);

    log.info('⏰ MANI time heartbeat gossip started (every 30 s)');
  }

  /**
   * Start the PULSE heartbeat emit loop — 1 s cadence per PULSE_CONFIG.
   * Each heartbeat's meshState carries the yakcoin contribution claim
   * (wormhole-sealed nodeId+epoch from pq-bridge) when the node is
   * attested; unattested nodes emit heartbeats without the field.
   */
  _startPulseHeartbeat() {
    // can_attest_time (entropyFlags bit0) — MANI tier ≥ PTP per the
    // wire format; the detector reports, the claim stays honest.
    setTimeTrustProvider(() => this.timeSource?.hasHighPrecisionTime?.() === true);
    // NPU execution proof — rust-embed's /npu/proof runs a nonce-seeded
    // GEMM on real silicon; the nonce binds to the epoch so proofs can't
    // be replayed across epochs. Absent service/NPU → claim omits it.
    setProofProvider(createNpuProofProvider());
    // Personhood binding — the persistent identity key (seed-derived,
    // oracleHash-invariant) signs pid→nodeId→epoch into every claim.
    // The pid is publicly derivable from the carried pubkey via
    // wormhole-sealed AVOTH — verifiable by any peer, no lookup.
    setPersistentIdentityProvider(() => this.identity.getPersistentIdentity());
    // Claim piggyback window — first N beats of each 30s epoch carry the
    // contribution claim; the rest carry heartbeat fields only.
    const PULSE_CLAIM_EPOCH_SECS = 30;
    const PULSE_CLAIM_BEATS = 5;
    const emit = async () => {
      if (!this.gossip || !this.pulseSync) return;
      try {
        // The contribution claim is epoch-bound (30s) — re-sending the
        // identical payload on all ~30 beats of an epoch is ~10-15KB/beat
        // of dead weight. Piggyback it on the first few beats of each
        // epoch only; the small window absorbs wire transitions/loss at
        // the boundary while claim consumers observe one copy per epoch.
        const beatInEpoch = Math.floor(Date.now() / 1000) % PULSE_CLAIM_EPOCH_SECS;
        const meshState = beatInEpoch < PULSE_CLAIM_BEATS ? await withContribution({}) : {};
        // Slashable self-assertion: keystore-sign the canonical epoch
        // assertion committing our claim leaf — keystore key is what
        // node_id derives from, so evidence can bind it. Bridge down →
        // honest absence (no assertion), same posture as seal derive.
        if (meshState.contribution) {
          this._canonicalNodeId = meshState.contribution.nodeId;
          const ks = await keystorePublicInfo();
          this._keystorePubkey = ks?.publicKey || null;
          this._keystoreHwFp = ks?.hardwareFingerprint || null;
          const a = await selfAssertClaim(
            meshState.contribution,
            ClaimLedger.claimLeafBytes(meshState.contribution),
            keystoreSign, this._keystorePubkey);
          if (a) meshState.contribution.claimAssert = a;
        }
        const heartbeat = this.pulseSync.createHeartbeat(meshState);
        this.gossip.spreadRumor('pulse:heartbeat', heartbeat);
      } catch (err) {
        log.warn('pulse heartbeat emit failed', { error: err.message });
      }
    };

    // First beat after a short delay (let gossip warm up), then 1 s cadence
    setTimeout(emit, 3_000);
    this._pulseHeartbeatInterval = setInterval(emit, PULSE_CONFIG.heartbeatIntervalMs);

    log.info('💓 PULSE heartbeat chain started (every 1 s, yakcoin claims in meshState)');
  }

  /**
   * Handle an incoming pulse:heartbeat rumor — feeds HeartbeatChain
   * health monitoring and AGUWA's Kuramoto observation.
   */
  _handlePulseHeartbeat(data, origin) {
    if (data?.nodeId === this.identity.identity.nodeId) {
      // Echo of our own emission is normal gossip flow — but a heartbeat
      // carrying OUR nodeId at a sequence we emitted with a DIFFERENT hash
      // is a live clone operating our identity. This is the only self-
      // impersonation signal available: cryptographic checks cannot
      // distinguish a clone (it holds our key), only divergent output can.
      const mine = this.pulseSync?.healthMonitor?.nodes?.get(data.nodeId)?.chain
        ?.find(h => h.sequence === data.sequence);
      if (mine && mine.hash !== data.hash) {
        this._handleSelfImpersonation({
          sequence: data.sequence,
          ourHash: mine.hash,
          theirHash: data.hash,
          origin,
        });
      }
      return;
    }
    this.pulseSync?.receiveHeartbeat(data);
    // Witness side of yakcoin transport — fork detection + epoch claims.
    // Verify the beat's ML-DSA signature before its claim can be
    // attested: unsigned/forged beats are evidence, not attestable.
    let verified = 'unsigned';
    if (data?.signature) {
      const pubKey = this._resolvePeerPublicKey(data.nodeId);
      if (!pubKey) {
        verified = 'unsigned'; // can't resolve key — treat as unverified
      } else {
        try {
          verified = this.identity.verify(data.hash, data.signature, pubKey)
            ? 'verified' : 'forged';
        } catch {
          verified = 'forged';
        }
      }
      if (verified === 'forged') {
        log.error('PULSE forged heartbeat signature', { node: data.nodeId?.slice(0, 16), seq: data.sequence });
        yakosNotes.notifySecurityAlert({
          kind: 'forgery',
          summary: 'A PULSE heartbeat arrived with a forged signature',
          detail: `node ${data.nodeId?.slice(0, 16) || '?'}`,
        }).catch(() => {});
      }
    }
    this.claimLedger?.observe(data, { verified });
  }

  /**
   * A foreign heartbeat carrying our nodeId with a divergent chain hash is
   * proof our identity is cloned. We cannot win the crypto check — the clone
   * holds our key — so we publish a signed self-report attestation: the
   * legitimate keyholder formally disputing the forked segment. Throttled
   * to once per hour; each emission re-affirms the dispute.
   */
  _handleSelfImpersonation(evidence) {
    const now = Date.now();
    if (this._lastSelfImpersonationReport && now - this._lastSelfImpersonationReport < 3600000) {
      return;
    }
    this._lastSelfImpersonationReport = now;
    this._selfImpersonationCount = (this._selfImpersonationCount || 0) + 1;

    log.error('🚨 SELF-IMPERSONATION — cloned identity emitting divergent heartbeat chain', {
      sequence: evidence.sequence,
      ourHash: evidence.ourHash?.slice(0, 24),
      theirHash: evidence.theirHash?.slice(0, 24),
      origin: evidence.origin ? peerTag(evidence.origin) : 'unknown',
    });

    try {
      const attestation = this.meshRevocation?.createAttestation(
        this.identity.identity.nodeId,
        REVOCATION_REASONS.DOUBLE_SIGN,
        { kind: 'selfFork', ...evidence, selfReport: true },
      );
      if (attestation) this.khataTrust?.gossipAttestation(attestation);
    } catch (e) {
      log.warn('self-impersonation attestation failed', { error: e.message });
    }
  }

  /**
   * The quorum-aggregated claim set for an epoch — distinct attester
   * counts per claim after claim:attest gossip. This is the producer
   * side of EpochClaim.attestations: yakcoin settlement consumes these
   * counts when a chain is running. Returns [] before gossip wires in
   * or for epochs with no attested claims.
   */
  claimAttestedSet(epoch) {
    return this.attestationGossip?.attestedSet(epoch) || [];
  }

  /**
   * The EpochClaim-shaped input set for yakcoin settlement — witnessed
   * claims joined with distinct-attester counts, verified-evidence
   * class, proof verdicts, and KARMA age from consecutive attested
   * epochs. Every field is derived; nothing self-reported crosses.
   * `audits` carries witnessed audit labor (distinct signed verdicts
   * per auditor) for the ServiceAudit cap class — observed, never
   * self-reported.
   */
  claimSettlementInputs(epoch) {
    return {
      claims: this.attestationGossip?.settlementInputs(epoch) || [],
      audits: this.auditDuty?.auditLabor(epoch) || [],
    };
  }

  /**
   * claim:receipt intake — an issuer attests work WE did. Shape-check
   * and signature-verify before holding; worker/epoch/seal binding is
   * enforced at commit time by the receipt provider (only a receipt
   * bound to OUR nodeId and OUR epoch seal can enter our claim).
   */
  _handleClaimReceipt(msg) {
    const r = msg?.receipt;
    if (!r) return;
    if (JSON.stringify(r).length > MAX_RECEIPT_JSON_BYTES) return;
    if (receiptShapeError(r)) {
      log.warn('malformed claim:receipt', { from: msg?.from?.slice?.(0, 24) });
      return;
    }
    const check = verifyReceipt(r, { dokoRegistry: this.dokoRegistry });
    if (check.verdict === 'reject') {
      log.warn('rejected claim:receipt', { reason: check.reason });
      return;
    }
    let bucket = this.receiptBook.get(r.epoch);
    if (!bucket) {
      bucket = new Map();
      this.receiptBook.set(r.epoch, bucket);
    }
    if (bucket.size < MAX_RECEIPTS_PER_CLAIM * 4) {
      bucket.set(r.jobId, r);
    }
  }

  /**
   * One node per hardware identity — pid-lockfile keyed on the
   * keystore-derived canonical node_id. A second process on the same
   * machine shares the keystore (same node_id) and is a farm shape:
   * its attestations dedupe to nothing at settlement, but refusing
   * startup keeps it out of the mesh entirely. Stale locks (dead pid)
   * are reclaimed; YAKMESH_ALLOW_MULTI=1 opts out for local dev.
   */
  async _acquireHardwareLock(pidOverride = null) {
    if (process.env.YAKMESH_ALLOW_MULTI === '1') return;
    // Lock key = persistentId — seed-derived, identical for every
    // process on this hardware, invariant across code upgrades.
    // (node_id can't be used: it is AVOTH(hw_fp‖signing_key) and the
    // signing key rotates per build, so different builds would miss
    // each other's lock.)
    if (this._hwLockPath) return; // already held — pre-identity acquisition or re-entry
    const pid = pidOverride || this.identity?.getPersistentId?.();
    if (!pid || typeof pid !== 'string') {
      // No persistent identity → the node cannot claim anything anyway;
      // refuse rather than run an unidentifiable instance.
      throw new Error('hardware instance lock: persistentId unavailable — identity init failed');
    }
    const dir = join(process.env.XDG_RUNTIME_DIR || tmpdir(), 'yakmesh');
    mkdirSync(dir, { recursive: true });
    // Pid contains ':' separators — strip to trits for a safe filename.
    const lockKey = pid.replace(/[^A-Za-z0-9]/g, '').slice(0, 40);
    const lockPath = join(dir, `node-${lockKey}.lock`);
    const claim = () => {
      writeFileSync(lockPath, `${process.pid}\n`, { flag: 'wx' });
      this._hwLockPath = lockPath;
    };
    try {
      claim();
    } catch (e) {
      if (e.code !== 'EEXIST') throw e;
      const holder = parseInt(readFileSync(lockPath, 'utf8'), 10);
      let alive = false;
      if (Number.isInteger(holder) && holder !== process.pid) {
        try { process.kill(holder, 0); alive = true; }
        catch (kErr) { alive = kErr.code === 'EPERM'; }
      }
      if (alive) {
        throw new Error(`hardware identity already running as pid ${holder} — ` +
          'one node per machine (YAKMESH_ALLOW_MULTI=1 overrides for dev)');
      }
      // Stale lock — the holder is gone; take it over.
      rmSync(lockPath, { force: true });
      claim();
    }
    log.info(`🔒 Hardware instance lock held (${pid.slice(0, 24)}…)`);
  }

  /**
   * Issuer side — sign a work receipt for a worker's attested result
   * and deliver it directly. `worker` = {nodeId, epoch, seal} (the
   * worker's claim binding — it must match their claim or the receipt
   * is unclaimable). The issuer attests; settlement stays witnessed.
   */
  issueReceipt(worker, fields, targetPeerId) {
    const receipt = signReceipt({
      jobId: fields.jobId,
      workerNode: worker.nodeId,
      epoch: worker.epoch,
      workerSeal: worker.seal,
      workClass: fields.workClass,
      resultHash: fields.resultHash,
      feePaid: fields.feePaid ?? 0,
    }, {
      publicKey: this.identity.identity.publicKey,
      secretKey: this.identity.identity.secretKey,
      // Issuer authority is the service DOKO's pid, not the machine pid —
      // that's what verifyReceipt's 'accept' path resolves authority on.
      persistentId: this.issuerServicePid || this.identity.getPersistentId?.(),
      // Embed the authority DOKO — committed by the signature so every
      // observer verifies the same credential (no registry divergence).
      doko: this.issuerDokoId ? this.dokoRegistry?.get?.(this.issuerDokoId) : null,
    });
    if (!receipt) return null;
    if (targetPeerId && this.mesh?.sendTo) {
      this.mesh.sendTo(targetPeerId, { type: 'claim:receipt', receipt });
    }
    // Self-work: a receipt for OUR canonical id must land in our own
    // receiptBook — sendTo only reaches peers, and we never dial ourselves.
    if (worker.nodeId === this._canonicalNodeId) {
      this._handleClaimReceipt({ receipt });
    }
    return receipt;
  }

  /**
   * WITNESSED-tier state: whether this node holds a verified k-of-m
   * stratum-1 pulse quorum, and the measured offset/bound if so.
   */
  witnessedTimeState() {
    return this.witnessedTime?.witnessedState() ||
      { eligible: false, attesters: 0, offsetMs: null, boundMs: null };
  }

  /**
   * Attestation emit loop — at each 30s epoch close, sign and gossip a
   * batch attesting every claim witnessed in the just-closed epoch.
   * Attestations are witness statements, never claim re-broadcasts.
   */
  _startAttestationLoop() {
    let lastClosed = -1;
    this._attestationInterval = setInterval(async () => {
      const closedEpoch = Math.floor(Date.now() / 30000) - 1;
      if (closedEpoch <= lastClosed || !this.attestationGossip) return;
      lastClosed = closedEpoch;
      // Recompute every witnessed claim's wormhole seal before we
      // vouch for the set — the batch excludes sealVerified === false.
      // Bridge unreachable → claims attest unverified (deferred to
      // settlement); this call never throws.
      try {
        const sealHealth = await this.claimLedger?.verifyEpochSeals(closedEpoch);
        if (sealHealth) {
          this.envelopeController?.observeEpochHealth(sealHealth.valid, sealHealth.invalid);
        }
      } catch (e) { log.warn('seal verification failed', { epoch: closedEpoch, error: e.message }); }
      const batch = await this.attestationGossip.buildBatch(closedEpoch);
      if (batch) {
        // Cargo-only propagation — TME slices carry oversized batches.
        this._evCargoRing?.push({ ...batch, id: `att:${closedEpoch}` });
        if (this._evCargoRing && this._evCargoRing.length > 64) this._evCargoRing.shift();
        log.debug('claim attestations published on cover', { epoch: closedEpoch, items: batch.items.length });
      }
      // Hourglass-attest the witnessed claim-set Merkle root — one
      // signature per MANI epoch; a 409 means our witnessed set diverged
      // from the first attester's (surfaced as attestationConflict).
      let att = null;
      try {
        att = await this.claimLedger?.attestEpoch(closedEpoch);
        if (att && !att.conflict) {
          log.debug('epoch claim root hourglass-attested',
            { epoch: closedEpoch, root: att.claimRoot, claims: att.claims });
        }
      } catch (e) {
        log.warn('epoch attestation failed', { epoch: closedEpoch, error: e.message });
      }
      // Audit duty — activity-driven, not flag-driven. Only claims
      // with nonzero jobRoots (real committed work) enter the plan;
      // when the job pipeline is empty the plan is empty and the
      // dispatcher sleeps. Eligible auditors = directly-connected
      // peers (routable), excluding each claimer inside plan().
      try {
        const epochRoot = att?.claimRoot
          ?? (await this.claimLedger?.epochClaimRoot(closedEpoch))?.root;
        if (epochRoot) {
          const realClaims = (this.claimLedger?.epochClaims(closedEpoch) || [])
            .filter(c => c.jobRoot && c.jobRoot !== '0'.repeat(64));
          if (realClaims.length) {
            // Eligible auditors = witnessed epoch participants + self —
            // built from the SAME committed claim set epochRoot covers,
            // so every node computes the identical pool and the identical
            // plan. Drawing from the local peer table (what this replaced)
            // made assignments diverge per node. Under YAK-TUN every
            // member is routable via virtual IP, so "directly-connected"
            // is no longer needed for reachability.
            const eligible = [...new Set([
              this.identity.identity.nodeId,
              ...(this.claimLedger?.epochClaims(closedEpoch) || [])
                .map(c => c.yakmeshNodeId || c.nodeId),
            ])];
            const issued = this.auditDuty?.issueAudits(epochRoot, closedEpoch, realClaims, eligible);
            if (issued?.length) {
              log.info('audit duties issued', { epoch: closedEpoch, audits: issued.length });
            }
          }
        }
      } catch (e) { log.warn('audit issue failed', { epoch: closedEpoch, error: e.message }); }
      // Disperse the witnessed claim set via TME — the share record
      // survives even if this node goes dark before settlement.
      try {
        this.claimDurability?.encodeEpoch(closedEpoch);
      } catch (e) {
        log.warn('claim-set dispersal failed', { epoch: closedEpoch, error: e.message });
      }
      // Settlement handoff — the epoch whose attestation window froze
      // at this boundary (C's attestations collect during C+1 and freeze
      // at the C+2 boundary) drops its witnessed claim set for yakcoind.
      if (closedEpoch > 0) this._dumpSettlementInputs(closedEpoch - 1);
    }, 30_000);
    log.info('🖊️ Attestation gossip loop started (epoch-close batches)');
  }

  /**
   * Handle an incoming time:heartbeat rumor from a peer.
   * Keeps track of the best (lowest stratum) grandmaster in the mesh.
   */
  _handleTimeHeartbeat(data, origin) {
    // Ignore our own heartbeats
    if (origin === this.identity.identity.nodeId) return;

    // AGUWA Kuramoto coupling: feed heartbeat arrival time so phase correction converges
    // This is the critical wiring that makes aguwa.now() converge across peers
    aguwa.onHeartbeat(origin, aguwa.now());

    // WITNESSED tier: signed stratum-1 pulses feed the quorum collector
    this.witnessedTime?.observePulse(data);

    // Update peer's MANI trust in AGUWA so coupling strength is calculated correctly
    const aguwaPeer = aguwa.peers.get(origin);
    if (aguwaPeer && data.trustLevel) {
      aguwaPeer.capabilities = { ...aguwaPeer.capabilities, maniTrust: data.trustLevel };
    }

    const peerStratum = data.stratum ?? 16;
    const peerLocked = !!data.lock;
    const currentBest = this.meshTimeReference;

    // Accept if:  no current reference, OR this peer has a lower (better) stratum,
    //             OR same stratum but this one is locked and current isn't
    const dominated =
      !currentBest ||
      peerStratum < (currentBest.stratum ?? 16) ||
      (peerStratum === (currentBest.stratum ?? 16) && peerLocked && !currentBest.lock);

    if (dominated) {
      this.meshTimeReference = {
        ...data,
        receivedAt: aguwa.now(),
        fromNodeId: origin,
      };

      log.info(`⏰ Mesh time reference updated — ${data.nodeName || peerTag(origin)} ` +
        `stratum ${peerStratum}, lock=${peerLocked}, ` +
        `sats=${data.satellites?.used ?? 0}/${data.satellites?.visible ?? 0}` +
        (data.publicNtp ? `, ntp=${data.publicNtp}` : ''));
    } else if (currentBest && origin === currentBest.fromNodeId) {
      // Same grandmaster, refresh its data
      this.meshTimeReference = {
        ...data,
        receivedAt: aguwa.now(),
        fromNodeId: origin,
      };
    }

    // AGUWA → GeoProof: auto-register GPS/Atomic peers as landmarks
    // Locked peers have stratum-1 timing — ideal distance-bound anchors
    if (peerLocked) {
      this._ensureGeoProofService();
      if (this.geoProofService) {
        const lm = this.geoProofService.landmarkRegistry.get(origin);
        if (!lm) {
          this.geoProofService.registerLandmark({
            nodeId: origin,
            name: data.nodeName || `GPS-${peerTag(origin)}`,
            timeSource: data.trustLevel || 'gps',
          });
          log.debug(`📍 Auto-registered GPS peer as geo-proof landmark`, { peer: peerTag(origin) });
        }
      }
    }
  }

  /**
   * Lazily initialize GeoProofService if it hasn't been created yet.
   * Requires timeSource and identity to be available.
   */
  _ensureGeoProofService() {
    if (this.geoProofService) return;
    if (!this.timeSource || !this.identity) return;
    this.geoProofService = new GeoProofService({
      nodeId: this.identity.identity.nodeId,
      timeSourceDetector: this.timeSource,
    });
    // SHERPA-discovered beacons carry geo coordinates — wire the service so
    // crawls register landmarks and feed RTT measurements (dead branch
    // otherwise: geoProofService was never assigned on the discovery layer).
    this.sherpa?.setGeoProofService(this.geoProofService);
    // KHATA trust tier may already exist — it consumes geo proofs for
    // GEO_PROOF_ANNOUNCE/LANDMARK gossip
    this.khataTrust?.setComponents({ geoProofService: this.geoProofService });
  }

  /**
   * Start periodic AGUWA → GeoProof measurement feed.
   * Every 60 s, reads propagation delays from AGUWA and feeds them
   * into GeoProofService as RTT-equivalent measurements.
   */
  _startAguwaGeoFeed() {
    const FEED_INTERVAL = 60_000; // 60 s

    this._aguwaGeoFeedInterval = setInterval(() => {
      if (!this.geoProofService) return;
      const delays = aguwa.getPropagationDelays();
      if (delays.size === 0) return;
      this.geoProofService.addAGUWAMeasurements(delays);
    }, FEED_INTERVAL);

    log.info('📍 AGUWA → GeoProof measurement feed started (every 60 s)');
  }

  /**
   * Initialize the KOMM Stack (KATHA + VANI + YURT + GUMBA)
   * This provides the chat, voice, room, and access control backend.
   */
  _initKommStack() {
    log.info('💬 Initializing KOMM Stack...');

    // KATHA — Chat messaging hub
    this.kathaHub = new KathaHub();
    log.debug('   KATHA: Chat messaging hub ready');

    // KEY RESOLVER — unified public-key cascade. SHERPA attaches lazily
    // below (it initializes after the KOMM stack).
    this.keyResolver = new KeyResolver({ identity: this.identity });
    this.keyResolver.attachNetwork(this.mesh);

    // NAMCHE — 7-gate DOKO verification + cache. DOKOs enter via the
    // /namche/verify API; verified keys become resolvable for GUMBA proofs.
    this.namcheGateway = new NamcheGateway({
      networkName: this.genesisNetwork?.networkName,
    });
    this.keyResolver.attachNamche(this.namcheGateway);

    // GUMBA — Access control (initialized before YURT, which depends on it)
    this.gumbaHub = new GumbaHub(this.identity, this.mesh?.annex, {
      keyResolver: this.keyResolver,
    });
    log.debug('   GUMBA: Access control hub ready');

    // YURT — Room directory (depends on identity, gumbaHub, mesh)
    this.yurtHub = new YurtHub(this.identity, this.gumbaHub, this.mesh, {
      keyResolver: this.keyResolver,
    });
    this.yurtHub.start();
    log.debug('   YURT: Room directory + gossip started');

    // VANI — Voice/video calling
    this.vaniHub = new VaniHub({
      localPeerId: this.identity.identity.nodeId,
      onSignal: (signal) => {
        // Route to signal.toPeer when the signal names its target — call
        // metadata (SDP, ICE) is point-to-point by nature and must not
        // flood the mesh. Broadcast/group signals keep the rumor.
        if (signal.toPeer) {
          this.mesh?.sendTo(signal.toPeer, {
            type: 'VANI_SIGNAL', signal,
            origin: this.identity.identity.nodeId,
          });
        } else {
          this.gossip.spreadRumor('vani:signal', {
            signal,
            origin: this.identity.identity.nodeId,
          });
        }
      },
    });
    log.debug('   VANI: Voice/video signaling hub ready');

    // Wire KOMM gossip handlers (incoming KATHA/VANI/YURT/GUMBA rumors)
    wireKommGossip(this.mesh, this.kathaHub, this.vaniHub, this.yurtHub, this.gumbaHub);

    log.info('✓ KOMM Stack initialized (KATHA + VANI + YURT + GUMBA)');
  }

  /**
   * Initialize DARSHAN content streaming gateway
   */
  _initDarshan() {
    log.info('📺 Initializing DARSHAN...');

    this.darshanGateway = new DarshanGateway(this.identity, {
      maxBandwidth: this.config.darshan?.maxBandwidth || Infinity,
      // GUMBA bundle-gated access — accessList on content is a bundle id;
      // verifyAccess resolves it through GumbaHub.handleAccessRequest
      // (gate verify → session). No hub → deny, never silent-grant.
      accessController: {
        verifyAccess: (proof, _keyLookup, bundleId, viewerId) =>
          this.gumbaHub
            ? this.gumbaHub.handleAccessRequest(bundleId, proof, viewerId)
            : Promise.resolve({ granted: false, reason: 'GUMBA not initialized' }),
      },
    });

    // Wire DARSHAN gossip handlers
    wireDarshanGossip(this.mesh, this.darshanGateway);

    log.info('✓ DARSHAN initialized (content streaming gateway)');
  }

  /**
   * Initialize NAKPAK onion routing
   * Provides post-quantum anonymous routing for sensitive messages.
   */
  _initNakpak() {
    log.info('🧅 Initializing NAKPAK...');

    this.nakpakRouter = new NakpakRouter({
      nodeId: this.identity.identity.nodeId,
      onMessageReceived: (message) => {
        log.debug(`📦 NAKPAK message received: ${message.id?.slice(0, 16) || 'unknown'}...`);
        this.mesh.emit('nakpak:message', message);
      },
      onForward: (packet) => {
        // Forward the packet to the next hop via mesh
        const nextHop = packet.nextHop;
        if (nextHop && this.mesh.sendTo) {
          this.mesh.sendTo(nextHop, {
            type: 'nakpak:relay',
            packet,
          });
        }
      },
    });

    // Register known peers as NAKPAK nodes
    // Re-register whenever new peers connect
    this.mesh.on('peer-registered', (peerId) => {
      const peerInfo = this.mesh.peers?.get(peerId);
      if (peerInfo?.identity?.publicKey || peerInfo?.publicKey) {
        this.nakpakRouter.registerNode(peerId, peerInfo.identity?.publicKey || peerInfo.publicKey);
      }
    });

    // Handle incoming NAKPAK relay packets
    this.mesh.on('rumor', (topic, data, origin) => {
      if (topic === 'nakpak:relay' && data.packet) {
        this.nakpakRouter.relay.handlePacket(data.packet);
      }
    });

    log.info('✓ NAKPAK initialized (post-quantum onion routing)');
  }

  /**
   * Initialize SAKSHI witness consensus
   * Observational capability system for node behavior monitoring.
   */
  /**
   * Initialize the v2.4 KHATA trust tier — accumulate-only wiring.
   *
   * Attestations are created from observed evidence, signed, gossiped via
   * the rumor layer, verified on receipt, and fed into MeshRevocation /
   * SybilGraph / AttestationAccountability. Revocation certificates are
   * logged and broadcast when quorum math triggers — but NOTHING is
   * enforced: isRevoked never gates peers, no node is refused or dropped.
   * Enforcement is a separate decision pending multi-node quorum testing.
   */
  _initKhataTrust() {
    log.info('🕉️ Initializing KHATA trust tier (accumulate-only)...');

    const myNodeId = this.identity.identity.nodeId;

    // MeshRevocation — attestation collection + threshold math
    this.meshRevocation = new MeshRevocation({
      myDokoId: myNodeId,
      privateKey: this.identity.identity.secretKey,
      resolvePublicKey: (id) => this.keyResolver?.resolve(id) || null,
      getActiveNodeCount: () => (this.mesh?.peers?.size || 0) + 1,
    });
    this.meshRevocation.start();

    // Quorum reached → build + broadcast the certificate. Accumulate-only:
    // receivers verify and log; nobody enforces.
    this.meshRevocation.on('revoked', async (ev) => {
      log.error('🚨 MESH REVOCATION QUORUM — certificate issued (NOT enforced)', {
        dokoId: ev.dokoId?.slice(0, 24),
        attestations: ev.attestations?.count,
      });
      try {
        const cert = await this.meshRevocation.createRevocationCertificate(ev.dokoId);
        await this.khataTrust?.broadcastRevocationCertificate(cert);
      } catch (e) {
        log.warn('Revocation certificate broadcast failed', { error: e.message });
      }
    });

    // Sybil graph — attestation edges + online/offline behavior accumulate
    this.sybilGraph = new SybilGraphAnalyzer({
      onSybilDetected: (cluster) =>
        log.error('🕸️ SYBIL cluster detected', { nodes: cluster.nodes?.length, score: cluster.suspicionScore }),
      onSuspiciousCluster: (cluster) =>
        log.warn('Suspicious cluster', { nodes: cluster.nodes?.length, score: cluster.suspicionScore }),
    });

    // Silicon parity — hardware fingerprints; duplicate fingerprint across
    // distinct nodeIds is a same-host Sybil tell
    this.siliconParity = new SiliconParityManager({
      onDuplicateFingerprint: (fp, dokoIds) =>
        log.error('🔬 Duplicate silicon fingerprint — shared hardware?', { fingerprint: fp?.slice(0, 16), dokoIds }),
      onVMDetected: (dokoId) =>
        log.warn('VM/emulation indicators', { node: peerTag(dokoId) }),
      onVerificationFailed: (dokoId, reason) =>
        log.warn('Silicon verification failed', { node: peerTag(dokoId), reason }),
    });

    // Attester accountability — who files attestations that later validate
    this.attestationAccountability = new AttestationAccountability();

    // Hardware attestation — self-benchmark once, cached. Peers have no
    // attestation source yet (silicon identities ≠ HW attestation objects),
    // so they honestly resolve to null → OBSERVER tier.
    this._hwAttestation = null;
    HardwareAttestation.createLocal()
      .then(att => { this._hwAttestation = att; })
      .catch(e => log.debug('Hardware attestation unavailable', { error: e.message }));

    // Trust tier registry — weighted attestation profiles (time source,
    // network age, endorsements, AES-NI). Accumulate-only: tiers are
    // computed and announced, never gated on.
    this.trustRegistry = new TrustTierRegistry({
      getTimeSource: (dokoId) => {
        if (dokoId !== myNodeId) return TIME_SOURCE.SYSTEM;
        const level = this.timeSource?.getStatus?.().trustLevel;
        return level === 'unsync' ? TIME_SOURCE.SYSTEM : (level || TIME_SOURCE.SYSTEM);
      },
      getNetworkAge: (dokoId) => {
        if (dokoId === myNodeId) return Date.now() - (this._bootedAt || Date.now());
        const seen = this.domainConsensus?.eligibility?.nodeFirstSeen?.get(dokoId);
        return seen ? Date.now() - seen : 0;
      },
      getEndorsementCount: () => 0, // no endorsement producer wired yet — honest zero
      getHardwareAttestation: async (dokoId) =>
        dokoId === myNodeId ? this._hwAttestation : null,
    });

    // The bridge — network transport + inbound dispatch + sig verification
    this.khataTrust = new KhataTrustIntegration({
      meshRevocation: this.meshRevocation,
      siliconParity: this.siliconParity,
      sybilGraph: this.sybilGraph,
      trustRegistry: this.trustRegistry,
      nodeIdentity: this.identity,
      geoProofService: this.geoProofService || null,
    });
    this.khataTrust.setPublicKeyResolver((id) => this.keyResolver?.resolve(id) || null);
    this.khataTrust.setNetworkLayer(
      // Directed traffic rides one envelope type through the mesh dispatch table
      (peerId, msg) => this.mesh.sendTo(peerId, { type: 'khata:trust:direct', inner: msg }),
      // Broadcast traffic rides the rumor layer (dedup + fanout handled there)
      (msg) => this.gossip?.spreadRumor('khata:trust', msg),
    );

    // Inbound directed trust messages
    this.mesh.on('khata:trust:direct', (msg, _ws, senderNodeId) => {
      if (msg?.inner) {
        this.khataTrust.handleMessage(msg.inner, senderNodeId)
          .catch(e => log.warn('khata-trust direct handling failed', { error: e.message }));
      }
    });

    // Inbound gossiped trust messages — origin is the signed rumor origin
    this.mesh.on('rumor', (topic, data, origin) => {
      if (topic === 'khata:trust' && data?.type) {
        this.khataTrust.handleMessage(data, origin)
          .catch(e => log.warn('khata-trust rumor handling failed', { error: e.message }));
      }
    });

    // Track attestation flow for accountability + sybil graph
    this.khataTrust.on('attestation-received', ({ attestation }) => {
      this.attestationAccountability.recordAttestation(
        attestation.attesterId, attestation.dokoId, attestation.reason);
      this.sybilGraph.addAttestation(attestation.attesterId, attestation.dokoId, attestation.timestamp);
    });
    this.khataTrust.on('revocation-certificate', ({ certificate, fromPeerId }) =>
      log.error('🚨 Revocation certificate received (verified, NOT enforced)', {
        target: certificate.dokoId?.slice(0, 24), from: peerTag(fromPeerId),
      }));

    // ── Evidence → signed attestations ──
    // claim-ledger events are provable observations; map them onto
    // REVOCATION_REASONS. Throttled to one attestation per (node, reason)
    // per hour — evidence accumulation, not gossip flooding.
    const REASON_MAP = {
      fork: REVOCATION_REASONS.DOUBLE_SIGN,
      proofForgery: REVOCATION_REASONS.INVALID_PROOFS,
      sealFailure: REVOCATION_REASONS.INVALID_PROOFS,
      bindingConflict: REVOCATION_REASONS.KEY_REUSE,
      attestationConflict: REVOCATION_REASONS.PROTOCOL_VIOLATION,
    };
    this._attestThrottle = new Map();
    const attestEvidence = (kind) => (ev) => {
      const nid = ev.yakmeshNodeId || ev.nodeId;
      if (!nid || nid === myNodeId) return;
      const key = `${nid}:${kind}`;
      const last = this._attestThrottle.get(key) || 0;
      if (Date.now() - last < 60 * 60 * 1000) return;
      try {
        const attestation = this.meshRevocation.createAttestation(
          nid, REASON_MAP[kind], { kind, epoch: ev.epoch, sequence: ev.sequence });
        this._attestThrottle.set(key, Date.now());
        this.khataTrust.gossipAttestation(attestation)
          .catch(e => log.debug('Attestation gossip failed', { error: e.message }));
      } catch (e) {
        log.debug('Attestation creation failed', { kind, error: e.message });
      }
    };
    for (const kind of Object.keys(REASON_MAP)) {
      this.claimLedger.on(kind, attestEvidence(kind));
    }

    // Feed the sybil graph's online/offline model
    this.mesh.on('peer-registered', (peerId) => this.sybilGraph.recordNodeOnline(peerId));
    this.mesh.on('peer-disconnected', (peerId) => this.sybilGraph.recordNodeOffline(peerId));

    // Announce our trust tier when peers join (debounced — it's a broadcast)
    this.mesh.on('peer-registered', () => {
      if (this._tierAnnouncePending) return;
      this._tierAnnouncePending = setTimeout(() => {
        this._tierAnnouncePending = null;
        this.khataTrust.announceTier()
          .catch(e => log.debug('Tier announce failed', { error: e.message }));
      }, 5000);
    });

    log.info('✓ KHATA trust tier active (attest + gossip + accumulate; enforcement OFF)');
  }

  /**
   * Domain consensus — quorum verification of domain claims for web serving.
   * Accumulate-only: peers are registered for eligibility (age/diversity DB),
   * verify requests are answered with signed proofs, claims can be initiated —
   * but NOTHING gates serving yet. Proofs and outcomes are logged/observable.
   */
  _initDomainConsensus() {
    const pendingVerifications = new Map(); // requestId -> { resolve, timer }

    this.domainConsensus = new DomainConsensusVerifier(
      this.identity,
      this.namcheGateway,
      this.config.domainConsensus || {},
    );

    this.domainConsensus.setNetworkLayer(
      // fetchBeacon — verifier side: pull the claimed domain's SHERPA beacon
      async (url, { timeout = 10000, maxSize = 65536 } = {}) => {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), timeout);
        try {
          const res = await fetch(url, {
            signal: controller.signal,
            headers: { Accept: 'application/json', 'User-Agent': 'YAKMESH-DomainVerify/1.0' },
          });
          if (!res.ok) throw new Error(`HTTP ${res.status}`);
          const text = await res.text();
          if (text.length > maxSize) throw new Error('Beacon too large');
          return JSON.parse(text);
        } finally {
          clearTimeout(timer);
        }
      },
      // requestVerification — claimant side: ask a peer to verify, await proof
      (peerId, request) => new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          pendingVerifications.delete(request.requestId);
          reject(new Error('Verification request timed out'));
        }, this.domainConsensus.config.verificationTimeout || 30000);
        pendingVerifications.set(request.requestId, { resolve, timer });
        try {
          this.mesh.sendTo(peerId, { type: 'domain-verify-request', ...request });
        } catch (err) {
          clearTimeout(timer);
          pendingVerifications.delete(request.requestId);
          reject(err);
        }
      }),
      // getVerifierPeers — live mesh peers; endpoint IP feeds /24 + ASN diversity
      async () => this.mesh.getPeers().map(p => {
        let ip;
        try { ip = new URL(String(p.endpoint).replace(/^ws/, 'http')).hostname; } catch { }
        return { nodeId: p.nodeId, ip, endpoint: p.endpoint };
      }),
    );

    // Verifier side — answer a claim request with a signed proof (or refusal)
    this.mesh.on('domain-verify-request', async (msg, _ws, fromPeerId) => {
      try {
        const result = await this.domainConsensus.handleVerificationRequest(msg);
        if (fromPeerId) {
          this.mesh.sendTo(fromPeerId, {
            type: 'domain-verify-response',
            requestId: msg.requestId,
            ...result,
          });
        }
      } catch (e) {
        log.debug('domain-verify-request handling failed', { error: e.message });
      }
    });

    // Claimant side — resolve the pending verification
    this.mesh.on('domain-verify-response', (msg) => {
      const pending = pendingVerifications.get(msg.requestId);
      if (!pending) return;
      clearTimeout(pending.timer);
      pendingVerifications.delete(msg.requestId);
      pending.resolve(msg);
    });

    // Accumulate eligibility — the age/diversity DB builds over time;
    // the 7-day verifier-age rule makes early claims fail closed anyway.
    this.mesh.on('peer-registered', (peerId) => {
      const peer = this.mesh.peers.get(peerId);
      let ip;
      try { ip = new URL(String(peer?.endpoint).replace(/^ws/, 'http')).hostname; } catch { }
      this.domainConsensus.registerPeer(peerId, { ip, endpoint: peer?.endpoint });
    });

    this.domainConsensus.on('claim-succeeded', (ev) =>
      log.info('Domain claim verified by quorum (observe-only)', {
        domain: ev.domain, proofs: ev.proofs?.length,
      }));
    this.domainConsensus.on('sybil-defense-triggered', (ev) =>
      log.warn('Domain claim rejected by Sybil defense', { reason: ev.reason }));
    this.domainConsensus.on('verification-completed', (ev) =>
      log.info('Verified domain claim as verifier (observe-only)', {
        domain: ev.domain, claimant: peerTag(ev.claimantNodeId),
      }));

    log.info('✓ Domain consensus active (verify + accumulate; serving gates OFF)');
  }

  _initSakshi() {
    log.info('👁️ Initializing SAKSHI...');

    this.sakshiWitness = new NodeWitness({
      nodeId: this.identity.identity.nodeId,
      ...this.config.sakshi,
    });

    // Behavior velocity monitor (detects rapid state changes / anomalies)
    this.velocityMonitor = new BehaviorVelocityMonitor({
      nodeId: this.identity.identity.nodeId,
      inferenceEngine: accel.inference,
    });

    // Track connection churn per peer via velocity monitor
    this.mesh.on('peer-registered', (peerId) => {
      this.velocityMonitor.observe(
        peerId,
        BEHAVIOR_DIMENSION.CONNECTION_CHURN,
        1 // connect event = +1
      );
    });

    this.mesh.on('peer-disconnected', (peerId) => {
      this.velocityMonitor.observe(
        peerId,
        BEHAVIOR_DIMENSION.CONNECTION_CHURN,
        -1 // disconnect event = -1
      );
    });

    // Track gossip message rates per origin
    if (this.gossip && this.mesh) {
      this._messageCountWindow = new Map(); // peerId -> count in current window

      this.mesh.on('rumor', (topic, data, origin) => {
        const rumor = { origin };
        if (!rumor.origin) return;
        const count = (this._messageCountWindow.get(rumor.origin) || 0) + 1;
        this._messageCountWindow.set(rumor.origin, count);
      });

      // Close the window every minute: observe the completed count as ONE
      // rate sample per origin. Observing the running cumulative count
      // per-message produces a sawtooth that always sits above the EMA —
      // the cause of the repeating ~60s 'elevated' false positives.
      this._messageCountInterval = setInterval(() => {
        for (const [origin, count] of this._messageCountWindow) {
          if (count > 0) {
            this.velocityMonitor.observe(
              origin,
              BEHAVIOR_DIMENSION.MESSAGE_RATE,
              count
            );
          }
        }
        this._messageCountWindow.clear();
      }, 60000);
    }

    log.info('✓ SAKSHI initialized (witness consensus + velocity monitoring)');
  }

  /**
   * Get current witness map (nodeId → NodeWitness) for CommitReveal quality weighting.
   * Built from known peers + our own SAKSHI witness profile.
   */
  _getWitnessMap() {
    const map = new Map();
    // Add our own witness
    if (this.sakshiWitness) {
      map.set(this.identity.identity.nodeId, this.sakshiWitness);
    }
    // Add known peer witnesses from velocity monitor profiles
    if (this.velocityMonitor?.profiles) {
      for (const [nodeId] of this.velocityMonitor.profiles) {
        if (!map.has(nodeId)) {
          // Create a basic witness for known peers based on observed behavior
          try {
            map.set(nodeId, new NodeWitness({ nodeId }));
          } catch { /* ignore — peer may not have full profile yet */ }
        }
      }
    }
    return map;
  }

  /**
   * Initialize YAK-TUN: The OS-to-Mesh native bridge
   */
  async _initYakTun() {
    log.info('🌐 Initializing YAK-TUN Native Interface...');
    // karmaModel may not exist yet at this init point — delegate lazily so
    // the trust gate reads the live model whenever it is created.
    const karmaDelegate = { getTrustLevel: (id) => this.karmaModel?.getTrustLevel(id) };
    const tunCfg = this.config.yaktun || {};
    const iface = process.env.YAKTUN_IFACE || tunCfg.iface || 'yak0';
    this.yakTun = new YakTun(iface, this.mesh, karmaDelegate);
    this.yakTun._selfNodeId = this.identity.identity.nodeId;
    this.yakTun._selfWsPort = this.config.network?.wsPort || 9080;
    const up = await this.yakTun.init(this.identity.identity.nodeId);
    // network.js consults this for overlay dials and wire policy
    this.mesh.yakTun = this.yakTun;

    // Wire B — UDP underlay + LAN discovery. Bind even when the TUN device
    // failed: hosts without admin still get discovery and wire-B heartbeats,
    // they just can't carry vIP traffic. Convention: same port number as
    // the mesh WS (UDP and TCP namespaces are disjoint). YAKTUN_UDP_PORT
    // overrides.
    const udpPort = parseInt(process.env.YAKTUN_UDP_PORT || tunCfg.udpPort || this.yakTun._selfWsPort, 10);
    await this.yakTun.initUnderlay(udpPort);

    // LAN discovery → auto-connect. Same-build nodes broadcast a
    // dialect-keyed beacon on the underlay port; the lower nodeId dials
    // first (deterministic tie-break halves simultaneous cross-dials),
    // the higher-id side falls in only if the peer stays visible but
    // unconnected past the grace window. Cooldowns keep us under the
    // remote connection-flood limiter.
    this._dialCooldowns = new Map();   // nodeId -> last dial ms
    this.yakTun.onPeerDiscovered = (nodeId, wsUrl, firstSeen) => {
      if (!wsUrl || this.mesh.peers.has(nodeId)) return;
      const selfId = this.identity.identity.nodeId;
      if (selfId > nodeId && (Date.now() - firstSeen) < 45_000) return;
      const last = this._dialCooldowns.get(nodeId) || 0;
      if (Date.now() - last < 30_000) return;
      this._dialCooldowns.set(nodeId, Date.now());
      log.info('YAK-TUN: LAN peer discovered — auto-connecting', {
        peer: peerTag(nodeId), wsUrl,
      });
      this.mesh.connect(wsUrl, nodeId).catch((err) => {
        log.warn('YAK-TUN: discovery dial failed', { peer: peerTag(nodeId), wsUrl, error: err.message });
      });
    };

    // Overlay promotion — event-driven, never blind timers. wire-B 'up'
    // transitions (datagram or ping) trigger exactly one overlay dial per
    // peer per cooldown window; a tun-primary peer instead gets its LAN
    // lifeline dialed so the dual-wire shape always converges.
    this._overlayDialAt = new Map();   // nodeId -> last overlay dial ms
    this._lifelineDialAt = new Map();  // nodeId -> last lifeline dial ms
    // Unreachable-peer backoff — a downed peer fails every dial the same
    // way, so consecutive failures stretch the retry 60s -> 2m -> 4m ->
    // ... capped at 15m instead of the flat sweep cadence forever.
    // Entries outlive the peer's registration: a flapping peer keeps its
    // backoff across disconnect/re-register cycles. A resolved dial (or
    // the wire appearing by other means) clears it.
    this._wireBack = new Map();        // `${nodeId}|${wire}` -> {fails,nextAt}
    const wireGate = (nodeId, wire) => {
      const st = this._wireBack.get(`${nodeId}|${wire}`);
      return !st || Date.now() >= st.nextAt;
    };
    const wireFail = (nodeId, wire) => {
      const k = `${nodeId}|${wire}`;
      const st = this._wireBack.get(k) || { fails: 0, nextAt: 0 };
      st.fails++;
      st.nextAt = Date.now() +
        Math.min(60_000 * 2 ** Math.min(st.fails - 1, 8), 900_000);
      this._wireBack.set(k, st);
      return st;
    };
    const wireOk = (nodeId, wire) => this._wireBack.delete(`${nodeId}|${wire}`);
    const tryOverlayDial = (nodeId) => {
      const peer = this.mesh.peers.get(nodeId);
      if (!peer) return;
      if (peer.wsVia === 'tun') { wireOk(nodeId, 'overlay'); return; }
      const last = this._overlayDialAt.get(nodeId) || 0;
      if (Date.now() - last < 60_000 || !wireGate(nodeId, 'overlay')) return;
      const ep = this.yakTun.overlayEndpointFor(nodeId);
      if (!ep) return;
      this._overlayDialAt.set(nodeId, Date.now());
      log.info('YAK-TUN: wire B proven — dialing overlay', { peer: peerTag(nodeId), ep });
      this.mesh.connect(ep, nodeId)
        .then(() => wireOk(nodeId, 'overlay'))
        .catch((err) => {
          // in-flight/self-dial rejects are races, not unreachability
          if (/in flight|self-dial/.test(err.message)) return;
          const st = wireFail(nodeId, 'overlay');
          if (st.fails <= 3 || st.fails % 10 === 0) {
            log.warn('YAK-TUN: overlay dial failed', { peer: peerTag(nodeId), ep, error: err.message, fails: st.fails });
          }
        });
    };
    const tryLifelineDial = (nodeId) => {
      const peer = this.mesh.peers.get(nodeId);
      if (!peer || peer.wsVia !== 'tun' || !peer.endpoint) return;
      if (peer.lifelineWs) { wireOk(nodeId, 'lifeline'); return; }
      const h = peer.endpoint.match(/^wss?:\/\/\[?([^\]:\/]+)/)?.[1];
      if (h && (MeshNetwork._isTunnelIp(h) || MeshNetwork._isLoopbackHost(h))) return; // not a real endpoint
      const last = this._lifelineDialAt.get(nodeId) || 0;
      if (Date.now() - last < 60_000 || !wireGate(nodeId, 'lifeline')) return;
      this._lifelineDialAt.set(nodeId, Date.now());
      log.info('YAK-TUN: tun primary — establishing LAN lifeline', {
        peer: peerTag(nodeId), endpoint: peer.endpoint,
      });
      this.mesh.connect(peer.endpoint, nodeId, { direct: true })
        .then(() => wireOk(nodeId, 'lifeline'))
        .catch((err) => {
          if (/in flight|self-dial/.test(err.message)) return;
          const st = wireFail(nodeId, 'lifeline');
          // First failures warn; a long-dead peer then only logs every
          // 10th dial so it stays visible without flooding the journal
          if (st.fails <= 3 || st.fails % 10 === 0) {
            log.warn('YAK-TUN: lifeline dial failed', {
              peer: peerTag(nodeId), error: err.message,
              fails: st.fails,
              retryMs: Math.min(60_000 * 2 ** Math.min(st.fails - 1, 8), 900_000),
            });
          }
        });
    };
    this.yakTun.onWireBUp = tryOverlayDial;
    // Wire B died — the overlay TCP riding it stalls until TCP timeout.
    // Close the stalled socket now; the existing close handler promotes
    // the lifeline to primary (or drops the dead second wire).
    this.yakTun.onWireBDown = (nodeId) => {
      const peer = this.mesh?.peers?.get(nodeId);
      if (!peer) return;
      const stalled = peer.wsVia === 'tun' ? peer.ws : peer.lifelineWs;
      if (stalled) {
        log.info('YAK-TUN: wire B down — closing stalled wire-B socket', { peer: peerTag(nodeId) });
        // terminate() not close() — the graceful close handshake cannot
        // complete on a dead wire; the socket would linger in CLOSING.
        try { stalled.terminate(); } catch { }
      }
    };
    this.mesh.on?.('peer-registered', (nodeId) => {
      const peer = this.mesh.peers.get(nodeId);
      if (!peer) return;
      // yakos-integrity: a new peer is precisely when binary reality
      // matters most — the peer is about to trust our routes, and we
      // are about to trust theirs. DECLARE a scan; the root sealing
      // authority acts. No-op on foreign hosts (undeclared capability).
      yakosIntegrity.requestSealScan();
      if (peer.wsVia === 'tun') tryLifelineDial(nodeId);
      else tryOverlayDial(nodeId);
    });

    // Immune response — the host watching its own binary reality. The
    // echo channel already carries the tamper state signed into every
    // response (peers can hold us to it); this watcher detects the
    // TRANSITION and raises the local alarm. A compromised node that
    // keeps silent is the failure mode this exists to prevent. Detection
    // is deliberately conservative: only positive tamper/rollback
    // verdicts from a FRESH authority count — a dead verify service is
    // degraded, never convicted.
    this._integrityWasCompromised = false;
    if (yakosIntegrity.isIntegrated()) {
      log.info('YakOS integrity bridge active — os-integrity capability declared');
      this._integrityWatcher = setInterval(() => {
        const compromised = yakosIntegrity.hostCompromised();
        if (compromised && !this._integrityWasCompromised) {
          const v = yakosIntegrity.readVerdict();
          log.error('🚨 HOST INTEGRITY COMPROMISED — seal verdict: ' + (v?.state || '?'), {
            tampered: v?.tamperedPaths || [],
            rollback: v?.rollbackPaths || [],
            note: 'this node is reporting its own compromise in signed echo responses — peers can weigh it',
          });
          yakosNotes.notifySecurityAlert({
            kind: 'integrity',
            summary: 'Host integrity compromised — seal verdict active',
            detail: `${(v?.tamperedPaths || []).length} tampered paths; signed echo responses already report it`,
          }).catch(() => {});
        } else if (!compromised && this._integrityWasCompromised) {
          log.info('host integrity restored — verdict back to non-compromised state');
        }
        this._integrityWasCompromised = compromised;
      }, 60_000);
      this._integrityWatcher.unref?.();
    }

    // Wire reconciler — a failed promotion dial is never re-armed by
    // events alone (wire B stays 'up', peer stays registered). Sweep
    // every peer once a minute; per-peer cooldowns and in-flight dedup
    // keep the actual dial rate at <=1/min/peer, well under the remote
    // connection-flood limiter.
    this._wireReconciler = setInterval(() => {
      for (const [nodeId] of this.mesh.peers) {
        const peer = this.mesh.peers.get(nodeId);
        if (!peer) continue;
        if (peer.wsVia === 'tun') tryLifelineDial(nodeId);
        else tryOverlayDial(nodeId);
      }
    }, 60_000);
    this._wireReconciler.unref?.();

    if (up && this.yakTun.active) {
      log.info(`🌐 YAK-TUN online: ${this.yakTun.virtualIp} / ${this.yakTun.virtualIpv6}`);

      // Mailbox gateway vIP — a drainer (bridge-secret holder) fronts the
      // well-known service address derived from the bridge nodeId, so any
      // meshed node can reach the mailbox at http://<vIP>:3080 without the
      // host ever seeing its IP. Deterministic: every node computes it
      // locally from 'relay-mailbox-yakmesh-dev'.
      this._svcRoutes = [];
      if (this._loadBridgeIdentity()?.kemSecretKey) {
        const mboxVip = this._bridgeVip = YakTun.vIpFor(
          this._loadBridgeIdentity().nodeId || 'relay-mailbox-yakmesh-dev');
        if (await this.yakTun.assignServiceIp(mboxVip)) {
          this._svcRoutes.push({ vIp: mboxVip, name: 'mailbox' });
          log.info(`🌐 Mailbox gateway live: http://${mboxVip}:3080 (vIP-fronted, mesh-scoped)`);
        }
      }

      // Announce our vIP so multi-hop peers can route to us — once now,
      // and on every new peer registration (cheap, idempotent). tunHost +
      // tunPort let multi-hop peers build our real underlay endpoint;
      // wsPort gives the overlay dial target port. svc carries service
      // routes (mailbox gateway) when we front them.
      const advHost = (this.mesh._getAdvertisedEndpoint?.() || '')
        .match(/^wss?:\/\/\[?([^\]:\/]+)/)?.[1] || null;
      const announce = () => this.gossip?.spreadRumor('tun:announce', {
        nodeId: this.identity.identity.nodeId,
        vIp: this.yakTun.virtualIp,
        vIp6: this.yakTun.virtualIpv6,
        tunHost: advHost,
        tunPort: this.yakTun.udpPort || null,
        wsPort: this.yakTun._selfWsPort,
        svc: this._svcRoutes.length ? this._svcRoutes : undefined,
      });
      announce();
      this.mesh.on?.('peer-registered', announce);
    } else {
      const why = this.yakTun.disabledReason || 'interface init returned false';
      log.warn(`🌐 YAK-TUN offline — L3 tunnel inactive (${why}). ` +
        `Mesh still runs on WS uplinks + UDP underlay/LAN discovery; ` +
        `to silence this notice set YAKTUN=off`);
    }

    // Route incoming TUN_PACKET messages from the mesh directly back into OS
    this.mesh.messageHandlers.get('TUN_PACKET')?.push?.((msg, ws, senderNodeId) => {
      if (this.yakTun && this.yakTun.active) {
        this.yakTun.onReceive(msg, senderNodeId);
      }
    }) || this.mesh.messageHandlers.set('TUN_PACKET', [(msg, ws, senderNodeId) => {
      if (this.yakTun && this.yakTun.active) {
        this.yakTun.onReceive(msg, senderNodeId);
      }
    }]);
  }

  // ─────────────────────────────────────────────────────────────────────────
  // MESH-MEDIATED MAILBOX TRANSPORT
  // A node with ≥1 live peer routes mailbox/registry HTTPS through the mesh —
  // the host sees only the forwarder's IP, never the requester's. Requests
  // ride MAILBOX_REQ to any connected peer; that peer fetches the allowlisted
  // yakmesh.dev path and answers MAILBOX_RES. This is a strict allowlist —
  // never an open proxy (an open mesh HTTP relay is an abuse vector).
  // Zero-peer nodes (true bootstrap) still fetch direct — the one irreducible
  // contact — then every subsequent mailbox touch is mesh-mediated.
  // ─────────────────────────────────────────────────────────────────────────

  _initMeshMailboxForward() {
    if (!this.mesh?.messageHandlers) return;
    this._mboxHttpPending = new Map();   // reqId → {resolve, timer}
    this._mboxFwdRate = new Map();       // senderNodeId → [timestamps]
    this._dirCache = null;               // {body, ts} — gossiped directory copy
    this._dirCargoFrom = new Map();      // peerId → last dir-cargo recv ts
    this.mesh.messageHandlers.set('MAILBOX_REQ', [
      (msg, ws, from) => { this._serveMailboxReq(msg, from); },
    ]);
    this.mesh.messageHandlers.set('MAILBOX_RES', [
      (msg) => this._recvMailboxRes(msg),
    ]);
    // VANI_SIGNAL — routed WebRTC signaling. Targeted signals (SDP offers,
    // ICE candidates) name their peer via signal.toPeer and now travel
    // point-to-point instead of leaking to a TTL-5 rumor flood. Broadcast
    // /group-call signals (toPeer null) keep the 'vani:signal' rumor.
    this.mesh.messageHandlers.set('VANI_SIGNAL', [
      (msg) => { if (msg?.signal) this.vaniHub?.handleSignal?.(msg.signal); },
    ]);

    // The directory rides JHILKE entropy cargo — the 30s cover channel is
    // the gossip carrier it was designed to be. Any node holding a fresh
    // copy re-serves it to every chirp-verified peer, so the directory
    // diffuses mesh-wide inside entropy frames — no dedicated wire type
    // for steady state. Cargo lands only from dialect-verified friends,
    // so outsider poisoning is impossible by construction.
    const jh = this.mesh.jhilke;
    if (jh) {
      jh.addCargoProducer('dir', (peerId) => this._entropyCargoFor(peerId), { budgetBytes: 131072 });
      jh.on('cargo:dir', (from, v) => this._recvEntropyCargo(from, { dir: v }));

      // time:heartbeat on cover — 30s broadcast = exact chirp cadence. The
      // rumor stays silent now; clock sync diffuses inside entropy frames.
      // Each node re-serves the freshest heartbeat it has seen (own or
      // forwarded), so the mesh gets TTL-depth through cover alone.
      jh.addCargoProducer('thb', () => this._thbCargoHB ?? null, { budgetBytes: 4096 });
      jh.on('cargo:thb', (from, hb) => {
        if (hb && typeof hb === 'object') {
          this._thbSeen ??= new Map();
          const id = hb.nodeId + ':' + hb.timestamp;
          if (!this._thbSeen.has(id)) {
            this._thbSeen.set(id, Date.now());
            if (this._thbSeen.size > 200) this._thbSeen.delete(this._thbSeen.keys().next().value);
            // Fresher-than-what-we-serve updates the re-serve source, so
            // heartbeats diffuse hop-by-hop through the cover channel.
            if (!this._thbCargoHB || hb.timestamp > this._thbCargoHB.timestamp) {
              this._thbCargoHB = hb;
            }
            this._handleTimeHeartbeat?.(hb, from);
          }
        }
      });

      // Moderation evidence on cover — audit verdicts + claim attestations
      // ride entropy frames so an accused node cannot observe its own
      // indictment propagating and time evasion. Ring-buffered re-serve
      // gives TTL-depth diffusion; consumers dedup by their own ids.
      this._evCargoRing = [];
      // Budget gates inline emission only — oversize rides TME slices, so
      // the ring can hold full-size attestation batches without starving
      // the frame. 8 newest items per chirp keeps bursts bounded.
      jh.addCargoProducer('ev', () =>
        this._evCargoRing.length ? { items: this._evCargoRing.slice(-8) } : null,
        { budgetBytes: 65536 });
      jh.on('cargo:ev', (from, ev) => {
        const items = ev?.items;
        if (!Array.isArray(items)) return;
        for (const item of items.slice(-8)) {
          const id = item?.id || JSON.stringify(item).slice(0, 200);
          if (!id || this._evCargoRing.some(r => r.id === id)) continue;
          this._evCargoRing.push({ ...item, id });
          if (this._evCargoRing.length > 64) this._evCargoRing.shift();
          // Feed the same consumers the rumor path feeds — cargo is a
          // second channel into existing ingestion, not a parallel store.
          if (item.type === 'audit:verdict') {
            if (this.auditDuty?.recordVerdict(item)) this._watchJudgment(item);
          } else if (item.items && item.epoch != null) {
            this.attestationGossip?.receive(item, from);
          }
        }
      });
    }

    // Directory push — a bridge-secret holder fetches servers.json on a
    // cadence and gossips it, so every meshed node (and every local consumer
    // of /api/servers) holds the live directory with zero host contact.
    // Temporal by design: entries are announcements of now, not records.
    if (this._loadBridgeIdentity()?.kemSecretKey) {
      const push = async () => {
        try {
          const resp = await fetch('https://yakmesh.dev/mesh/servers.json',
            { signal: AbortSignal.timeout(10000) });
          if (!resp.ok) return;
          const body = await resp.json().catch(() => null);
          if (body?.servers && Array.isArray(body.servers)) {
            this._dirCache = { body, ts: Date.now() };
            this.gossip?.spreadRumor('mbox:directory', { body, ts: Date.now() });
          }
        } catch (e) { log.debug(`directory push failed: ${e.message}`); }
      };
      this._dirPushTimer = setInterval(push, 60_000);
      this._dirPushTimer.unref?.();
      push();
    }
  }

  /** Cargo offered to a peer on its next entropy chirp. Fresh directory
   *  copies only; suppressed ~90s after that peer sent us one — theirs is
   *  at least as fresh, so echoing back wastes cover bytes. */
  _entropyCargoFor(peerId) {
    const now = Date.now();
    if (!this._dirCache || (now - this._dirCache.ts) > 120_000) return null;
    if ((now - (this._dirCargoFrom?.get(peerId) || 0)) < 90_000) return null;
    return { body: this._dirCache.body, ts: this._dirCache.ts };
  }

  /** Shape-checked merge — same trust rules as the mbox:directory rumor. */
  _recvEntropyCargo(fromPeerId, cargo) {
    const dir = cargo?.dir;
    if (dir?.body && typeof dir.ts === 'number' && Array.isArray(dir.body.servers)) {
      if (!this._dirCache || dir.ts > this._dirCache.ts) {
        this._dirCache = { body: dir.body, ts: dir.ts };
      }
      this._dirCargoFrom?.set(fromPeerId, Date.now());
    }
  }

  /** Strict allowlist — mailbox/directory/beacon reads + mailbox writes only. */
  _mailboxPathAllowed(path, method = 'GET') {
    if (typeof path !== 'string' || path.length > 512) return false;
    const u = path.split('?')[0];
    const allowed = [
      '/mesh/relay.php', '/mesh/registry.php', '/mesh/servers.json',
      '/mesh/beacon.php', '/mesh/health.php', '/.well-known/yakmesh/beacon',
    ];
    if (!allowed.includes(u)) return false;
    if (u === '/mesh/relay.php') {
      // relay.php GETs are bridgeinfo only — the public ?nodeId= drain is
      // gone; drains are destructive reads reserved for the POST poll path.
      if (method === 'GET') {
        const op = new URLSearchParams(path.split('?')[1] || '').get('op');
        if (op !== 'bridgeinfo') return false;
      } else if (/[?&]op=/.test(path)) {
        const op = new URLSearchParams(path.split('?')[1] || '').get('op');
        // admin ops carry the bridge secret — it must never ride the mesh
        if (op !== 'bridgeinfo') return false;
      }
    }
    return true;
  }

  /**
   * Shared upstream breaker — a flood of forwarded requests must never turn
   * a forwarder/drainer's real IP into a Hostinger-banned one. Opens for 60s
   * on upstream 429/5xx/timeout; while open we serve 503 without fetching.
   * Also caps total forwarded volume across ALL senders (30/min).
   */
  _mboxBreakerAllow() {
    this._mboxBreaker ||= { openUntil: 0, served: [] };
    const now = Date.now();
    if (now < this._mboxBreaker.openUntil) return false;
    this._mboxBreaker.served = this._mboxBreaker.served.filter(t => now - t < 60_000);
    if (this._mboxBreaker.served.length >= 30) return false;
    this._mboxBreaker.served.push(now);
    return true;
  }

  _mboxBreakerTrip(status) {
    if (status === 429 || status >= 500 || status === 0) {
      this._mboxBreaker.openUntil = Date.now() + 60_000;
      log.warn(`mailbox upstream breaker OPEN 60s (status ${status}) — protecting forwarder IP`);
    }
  }

  /** Forwarder side: fetch the allowlisted path at yakmesh.dev, respond via mesh. */
  async _serveMailboxReq(msg, fromNodeId) {
    const { reqId, method, path, body } = msg || {};
    if (typeof reqId !== 'string' || reqId.length > 64
      || (method !== 'GET' && method !== 'POST')
      || !this._mailboxPathAllowed(path, method)
      || (body !== undefined && (typeof body !== 'object' || JSON.stringify(body).length > 10 * 1024 * 1024))) {
      return; // malformed — drop silently
    }
    // ~4 req / 10s per requester — mesh-mediated doesn't mean unbounded
    const now = Date.now();
    const hits = (this._mboxFwdRate.get(fromNodeId) || []).filter(t => now - t < 10000);
    if (hits.length >= 4) {
      // Sustained flooding → witnessed strike. Three denied windows in 60s =
      // deliberate abuse, not a misbehaving poll cadence.
      this._mboxFlood ||= new Map();
      const f = (this._mboxFlood.get(fromNodeId) || []).filter(t => now - t < 60_000);
      f.push(now); this._mboxFlood.set(fromNodeId, f);
      if (f.length >= 3 && this.strikeRegistry) {
        const hwfp = this.mesh?.peers?.get(fromNodeId)?.capabilities?.hardwareFingerprint
          || this.mesh?.peers?.get(fromNodeId)?.hwFingerprint || null;
        try {
          this.strikeRegistry.issueStrike({
            nodeId: fromNodeId,
            hardwareFingerprint: hwfp || fromNodeId,
            reason: 'mailbox_forward_flood',
            evidence: { deniedWindows: f.length, path },
            attestors: [this.identity.identity.nodeId],
          });
          log.warn(`⚖️ strike issued: mailbox_forward_flood ${peerTag(fromNodeId)}`);
        } catch (e) { log.debug(`strike record failed: ${e.message}`); }
        this._mboxFlood.delete(fromNodeId);
      }
      return;
    }
    hits.push(now); this._mboxFwdRate.set(fromNodeId, hits);
    if (!this._mboxBreakerAllow()) {
      this.mesh.sendTo(fromNodeId, { type: 'MAILBOX_RES', reqId, status: 503, body: { error: 'mailbox upstream breaker open' } });
      return;
    }

    const isDir = method === 'GET'
      && (path === '/mesh/servers.json' || path === '/mesh/registry.php');
    let status = 200, out = null;
    if (isDir && this._dirCache && (now - this._dirCache.ts) < 60_000) {
      out = this._dirCache.body; // gossiped/cached copy — zero host contact
    } else {
      try {
        const resp = await fetch(`https://yakmesh.dev${path}`, {
          method,
          headers: body !== undefined ? { 'Content-Type': 'application/json' } : undefined,
          body: body !== undefined ? JSON.stringify(body) : undefined,
          signal: AbortSignal.timeout(12000),
        });
        status = resp.status;
        out = await resp.json().catch(() => null);
      } catch (e) {
        status = 502;
        out = { error: `mailbox forward failed: ${e.message}` };
      }
      this._mboxBreakerTrip(status === 502 ? 0 : status);
      if (isDir && status === 200 && out) {
        this._dirCache = { body: out, ts: now };
        // gossip-distribute the directory — every meshed node gets a copy
        this.gossip?.spreadRumor('mbox:directory', { body: out, ts: now });
      }
    }
    this.mesh.sendTo(fromNodeId, { type: 'MAILBOX_RES', reqId, status, body: out });
  }

  _recvMailboxRes(msg) {
    const p = this._mboxHttpPending?.get(msg?.reqId);
    if (!p) return;
    clearTimeout(p.timer);
    this._mboxHttpPending.delete(msg.reqId);
    p.resolve({ status: msg.status || 200, json: msg.body ?? null });
  }

  /**
   * Mailbox fetch — mesh-mediated when a peer is connected, direct HTTPS at
   * true bootstrap (zero peers = the one irreducible host contact). On mesh
   * timeout, retries one other peer before falling back to direct — and logs
   * it, since direct means our IP reaches the host (no silent downgrade).
   */
  async _mailboxFetch(path, { method = 'POST', body, timeout = 12000 } = {}) {
    const peers = [...(this.mesh?.peers?.keys() || [])];
    // Preferred rung: the mailbox gateway vIP — deterministic from the
    // well-known bridge nodeId, resolved by the kernel through yak0. The
    // host sees only the fronting drainer; our request is just IP traffic
    // inside the sealed tunnel.
    if (this.yakTun?.active) {
      const gw = YakTun.vIpFor(BRIDGE_NODE_ID);
      try {
        const resp = await fetch(`http://${gw}:3080${path}`, {
          method,
          headers: body !== undefined ? { 'Content-Type': 'application/json' } : undefined,
          body: body !== undefined ? JSON.stringify(body) : undefined,
          signal: AbortSignal.timeout(6000),
        });
        return { status: resp.status, json: await resp.json().catch(() => null), via: 'tun' };
      } catch { /* gateway unreachable — fall through to mesh path */ }
    }
    const direct = async () => {
      const resp = await fetch(`https://yakmesh.dev${path}`, {
        method,
        headers: body !== undefined ? { 'Content-Type': 'application/json' } : undefined,
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: AbortSignal.timeout(timeout),
      });
      return { status: resp.status, json: await resp.json().catch(() => null), direct: true };
    };
    if (peers.length === 0 || !this.mesh?.sendTo) return direct();
    // ANNEX wire cap is 256KB — oversized bodies can't ride the mesh
    const bodySize = body !== undefined ? JSON.stringify(body).length : 0;
    if (bodySize > 200 * 1024) {
      log.debug(`mailbox body ${bodySize}B exceeds mesh wire cap — direct HTTPS`);
      return direct();
    }

    const viaMesh = (target) => new Promise((resolve) => {
      const reqId = crypto.randomBytes(12).toString('hex');
      const timer = setTimeout(() => {
        this._mboxHttpPending.delete(reqId);
        resolve(null);
      }, timeout);
      this._mboxHttpPending.set(reqId, { resolve, timer });
      this.mesh.sendTo(target, { type: 'MAILBOX_REQ', reqId, method, path, body });
    });

    const first = peers[Math.floor(Math.random() * peers.length)];
    let res = await viaMesh(first);
    if (!res && peers.length > 1) {
      const second = peers.find(p => p !== first);
      if (second) res = await viaMesh(second);
    }
    if (res) return res;
    log.warn(`mailbox mesh path unreachable via ${peers.length} peer(s) — direct HTTPS fallback exposes our IP to the host`);
    return direct();
  }

  /**
   * Initialize SEVA — shared compute over the mesh.
   * Loads per-slot ONNX models from models/seva/<slot>.onnx and advertises
   * only slots that actually loaded. Math-only params; ANNEX transport.
   */
  async _initSeva() {
    const cfg = this.config.seva || {};
    const modelsDir = join(import.meta.dirname, '..', 'models', 'seva');

    // Capability = what actually loaded. Never advertise a slot we can't run.
    const availableSlots = new Set();
    if (cfg.enabled) {
      for (const slot of SEVA_CONFIG.validSlots) {
        if (SEVA_CONFIG.avothSlots.has(slot)) continue; // bridge-routed, not ONNX
        const mp = join(modelsDir, `${slot}.onnx`);
        if (!existsSync(mp)) continue;
        if (await accel.inference.loadModel(`seva:${slot}`, mp)) {
          availableSlots.add(slot);
        }
      }
    }

    // AVOTH slots are served only when the pq-bridge triad is reachable.
    const avothOk = !!cfg.enabled && await avothBridge.isAvailable(true);
    if (avothOk) {
      for (const slot of SEVA_CONFIG.avothSlots) availableSlots.add(slot);
    }

    // Provider taxonomy — honest, best-first ordering. Covers the whole
    // pipeline: native XRT/IRON kernels (mkc/crystal via pq-bridge),
    // ONNX EPs, GPU class, CPU — not just onnx or cherry-picked ISA.
    const providers = ['cpu'];
    if (accel.HW.nvGpu) providers.push('gpu-cuda');
    if (accel.HW.amdGpu) providers.push('gpu-amd');
    for (const ep of accel.HW.onnxProviders) providers.push(`onnx-${ep}`);
    if (avothOk) providers.push('avoth-triad', 'xrt-iron', 'mkc');
    if (accel.HW.amdNpu) providers.push('xdna');

    // MKC kernel family — bridge-resident NPU pipeline (XRT/IRON).
    // The kernel list is the dispatch surface utils/mkc.js exposes;
    // crystal roles are probed live (null → image not resident).
    let mkcCap = null;
    if (avothOk) {
      let crystalRoles = null;
      try { crystalRoles = (await mkc.crystalStatus())?.roles || null; } catch { /* image absent */ }
      mkcCap = {
        kernels: ['sha256', 'sha3', 'avoth', 'gf256', 'gf4', 'f3',
                  'rsParity', 'aes', 'tribhuj', 'mkc', 'crystal'],
        tiles: 16, crystalRoles,
      };
    }

    // TIVRA provider profile — the structured accel.HW snapshot peers
    // need for capability-aware dispatch + job qualification.
    const tivra = { ...accel.tivraProfile(), mkc: mkcCap };

    // Deterministic job material for avoth-* slots — same bytes on every
    // node, so spot-verification is exact equality, not approximation.
    const avothMessage = (seed, len) => {
      const out = Buffer.alloc(len);
      let block = crypto.createHash('sha3-256').update(`seva-avoth:${seed}`).digest();
      for (let i = 0; i < len; i++) {
        if (i > 0 && i % 32 === 0) {
          block = crypto.createHash('sha3-256').update(block).update(String(i)).digest();
        }
        out[i] = block[i % 32];
      }
      return out;
    };

    const sevaNet = {
      broadcast: (m) => this.mesh.broadcast(m),
      sendTo: (id, m) => this.mesh.sendTo(id, m),
    };

    this.seva = new SevaMeshHandler({
      identity: this.identity.identity,
      network: sevaNet,
      enabled: !!cfg.enabled,
      hardware: {
        npu: accel.HW.amdNpu,
        npuTops: accel.HW.amdNpuTops,
        npuGen: accel.HW.amdNpuGen,   // xdna1|xdna2 — xclbins don't cross gens
        gpu: accel.HW.nvGpu || accel.HW.amdGpu,
      },
      availableSlots,
      maxConcurrent: cfg.maxConcurrent || 10,
      avoth: avothOk,
      providers,
      tivra,
      executor: async (slot, params) => {
        if (!availableSlots.has(slot)) throw new Error(`no model for ${slot}`);

        // AVOTH family — deterministic, triad-executed, exactly verifiable
        if (SEVA_CONFIG.avothSlots.has(slot)) {
          if (slot === 'avoth-bench') {
            const count = Math.min(Math.max(1, Math.floor(params.count ?? 32)), 2000);
            const msgs = Array.from({ length: count }, (_, i) => avothMessage(i, 64));
            const r = await avothBridge.batchHash(msgs);
            return {
              total: r.total, hashesPerSec: r.hashes_per_sec,
              device: r.device, elapsedMs: r.elapsed_ms,
            };
          }
          const len = Math.min(Math.max(1, Math.floor(params.len ?? 64)), 4096);
          const msg = avothMessage(params.seed ?? 0, len);
          if (slot === 'avoth-sealed') {
            const epoch = Math.floor(params.epoch ?? avothBridge.currentEpoch());
            const seal = avothBridge.sealFromContext(`SEVA:${epoch}`);
            const digest = await avothBridge.hashSealed(msg, seal);
            return { digest, epoch };
          }
          const h = await avothBridge.hash(msg);
          return { digest: h.hash, device: 'triad' };
        }

        // params is a numbers-only object — flatten in sorted-key order
        const input = Float32Array.from(
          Object.keys(params).sort().flatMap(k => [].concat(params[k]))
        );
        // Feed the model's declared first input (usually "input"); check the
        // flattened vector against the declared shape so a wrong-size job
        // fails here, not inside ORT.
        const session = accel.inference._sessions.get(`seva:${slot}`);
        const meta = session?.inputMetadata?.[0];
        const inName = meta?.name || session?.inputNames?.[0] || 'input';
        const dims = (meta?.shape || []).filter(d => Number.isInteger(d) && d > 0);
        const expected = dims.reduce((a, b) => a * b, 1);
        if (dims.length && input.length !== expected) {
          throw new Error(`param size ${input.length} != model input ${dims.join('x')}`);
        }
        const out = await accel.inference.infer(`seva:${slot}`, { [inName]: input });
        if (!out) throw new Error('inference unavailable');
        const result = {};
        for (const [name, data] of Object.entries(out)) result[name] = Array.from(data);
        return result;
      },
    });
    this.seva.start();

    for (const t of Object.values(SEVA_CONFIG.messageTypes)) {
      this.mesh.on(t, (msg, ws, senderNodeId) => {
        this.seva.handleMessage(t, msg, senderNodeId);
      });
    }

    log.info(cfg.enabled
      ? `✓ SEVA serving compute — ${availableSlots.size} model slot(s) loaded`
      : '✓ SEVA consumer mode (set YAKMESH_SEVA_ENABLED=1 to serve compute)');
  }

  /**
   * Update transfer — package fetch/serve over direct ANNEX channels.
   * Announcer stages packages under data/packages/<hash>.zip; an opted-in
   * node pulls chunks from the announcer and verifies SHA3-256 end-to-end.
   */
  _initUpdateTransfer() {
    const dataDir = join(import.meta.dirname, '..', 'data');
    this.updateTransfer = new UpdateTransfer({
      mesh: this.mesh,
      tmeEncoder: this.tmeEncoder,
      packageDir: join(dataDir, 'packages'),
      stagingDir: join(dataDir, 'pending-update'),
    });
  }

  /**
   * After operator opt-in: pull the package from the announcer and stage
   * it under data/pending-update/ for the restart-time swap consumer.
   */
  async _fetchAcceptedPackage() {
    const offer = this._acceptedUpgrade;
    if (!offer?.packageHash || !this.updateTransfer) return;
    if (this.updateTransfer.hasPackage(offer.packageHash)) {
      // We already have it staged (e.g. we are the announcer)
      const src = join(import.meta.dirname, '..', 'data', 'packages', `${offer.packageHash}.zip`);
      const dest = join(import.meta.dirname, '..', 'data', 'pending-update', 'package.zip');
      await mkdir(join(import.meta.dirname, '..', 'data', 'pending-update'), { recursive: true });
      writeFileSync(dest, readFileSync(src));
      // Persist offer.json too — the supervisor verifies the staged zip
      // against it at swap time regardless of how it got there.
      writeFileSync(
        join(import.meta.dirname, '..', 'data', 'pending-update', 'offer.json'),
        JSON.stringify({
          packageHash: offer.packageHash,
          size: statSync(src).size,
          newCodeHash: offer.newCodeHash,
          announcerPersistentId: offer.announcerPersistentId,
          acceptedAt: offer.acceptedAt,
        }, null, 2)
      );
      offer.status = 'downloaded';
      log.info('UPDATE: package staged locally (self-serve)', { hash: offer.packageHash.slice(0, 12) });
      return;
    }
    try {
      log.warn('UPDATE: fetching package from announcer', {
        from: peerTag(offer.announcer), hash: offer.packageHash.slice(0, 12),
      });
      const res = await this.updateTransfer.fetchPackage(offer.announcer, offer.packageHash);
      offer.status = 'downloaded';
      offer.downloadedAt = Date.now();
      // Persist the offer+hash so the restart-time swap consumer can
      // re-verify without trusting in-memory state.
      writeFileSync(
        join(import.meta.dirname, '..', 'data', 'pending-update', 'offer.json'),
        JSON.stringify({
          packageHash: res.packageHash,
          size: res.size,
          newCodeHash: offer.newCodeHash,
          announcerPersistentId: offer.announcerPersistentId,
          acceptedAt: offer.acceptedAt,
        }, null, 2)
      );
      log.warn('UPDATE: package verified + staged — awaiting ACT restart', {
        hash: res.packageHash.slice(0, 12), size: res.size,
      });
    } catch (err) {
      offer.status = 'fetch_failed';
      log.error('UPDATE: package fetch failed', { error: err.message });
    }
  }

  /**
   * Initialize KARMA trust model
   * SAKSHI velocity alerts feed into KARMA trust assessments.
   */
  _initKarma() {
    log.info('☯️ Initializing KARMA...');

    this.karmaModel = new KarmaTrustModel({
      ...this.config.karma,
      inferenceEngine: accel.inference,
      // Resolve ephemeral nodeId → persistentId for evidence keying.
      // KARMA is persistent trust — it MUST survive the peer's code
      // upgrades (nodeId rotates every build; persistentId doesn't).
      // Checks live peers first, then the disconnect-history map.
      resolveId: (id) => {
        const peer = this.mesh?.peers?.get(id);
        if (peer?.identity?.persistentId) return peer.identity.persistentId;
        const hist = this._pidByNodeId?.get(id);
        if (hist?.pid) return hist.pid;
        return id;
      },
    });

    // Restore persisted KARMA state from disk (non-blocking, non-fatal)
    const karmaPath = `${this.config?.node?.dataDir || './data'}/karma-store.json`;
    this.karmaModel.loadFromDisk(karmaPath).then(ok => {
      if (ok) log.info(`☯️ KARMA restored from ${karmaPath} (${this.karmaModel.evidence.size} nodes)`);
    }).catch(() => { });

    // Auto-save KARMA on trust level changes (debounced to max once/30s inside saveToDisk)
    const saveKarma = () => {
      this.karmaModel.saveToDisk(karmaPath).catch(err => {
        log.debug('KARMA save failed (non-fatal)', { err: err.message });
      });
    };
    this.karmaModel.on('promoted', saveKarma);
    this.karmaModel.on('demoted', saveKarma);

    // Wire SAKSHI velocity alerts → KARMA trust adjustments (ternary: NEGATIVE/NEUTRAL/ignored)
    if (this.velocityMonitor) {
      this.velocityMonitor.onAlert((alert) => {
        const { nodeId, level, dimension, zScore } = alert;

        // ═══ TRIBHUJ ternary mapping ═══
        // CRITICAL → NEGATIVE karma (record as failed verification)
        // WARNING  → NEUTRAL observation (beacon sighting — keeps node active)
        // ELEVATED → ignored (normal variance — no karmic consequence)
        if (level === VELOCITY_ALERT.CRITICAL) {
          log.warn(`☯️ KARMA: Critical velocity alert for ${peerTag(nodeId)} (${dimension}, z=${zScore.toFixed(1)}) → NEGATIVE`);
          // Record negative evidence — failed behavioral verification
          this.karmaModel.recordDokoVerification(nodeId, {
            passed: false,
            reason: `Critical velocity anomaly: ${dimension} (z-score ${zScore.toFixed(1)})`,
          });

          // Schedule deep NPU anomaly assessment via ComputeScheduler (HIGH)
          const karmaEvidence = this.karmaModel.getEvidence(nodeId);
          this._scheduledAnomalyAssessment(nodeId, {
            karmaScore: karmaEvidence?.trustScore ? karmaEvidence.trustScore / 100 : 0.5,
          }).then(({ result }) => {
            if (result?.anomalyScore > 0.7) {
              log.warn(`👁️ SAKSHI: Deep assessment confirms anomaly for ${peerTag(nodeId)} (score=${result.anomalyScore.toFixed(3)})`);
            }
          }).catch(() => { }); // Non-fatal — scheduler may reject under load

        } else if (level === VELOCITY_ALERT.WARNING) {
          log.debug(`☯️ KARMA: Warning velocity alert for ${peerTag(nodeId)} (${dimension}) → NEUTRAL`);
          // Record beacon sighting (neutral — keeps node active, doesn't penalize)
          this.karmaModel.recordBeaconSighting(nodeId);
        }
        // ELEVATED → no karmic consequence (positive path: absence of negative)
      });
    }

    // Wire mesh peer events → KARMA beacon sightings (positive karma accumulation)
    this.mesh.on('peer-registered', (peerId) => {
      this.karmaModel.recordBeaconSighting(peerId);
    });

    // peer-registered fires after NAMCHE identity gates + ANNEX channel —
    // that handshake IS the peer's DOKO verification. Recording it lets a
    // verified peer reach SEEKING (required for YAK-TUN packet injection);
    // AWAKENED still requires mesh quorum for higher privileges.
    this.mesh.on('peer-registered', (peerId) => {
      this.karmaModel.recordDokoVerification(peerId, {
        passed: true,
        gatesChecked: 7,
        source: 'namche-registration',
      });
    });

    // Wire JHILKE chirp failures → KARMA. Repeated chirp-verification
    // failure means wrong codebase or an impersonation attempt — the same
    // evidence class as a failed DOKO verification.
    this.mesh.jhilke?.on('chirp:failed', ({ peerId, consecutiveFailures }) => {
      log.warn('JHILKE chirp failure evidence', { node: peerTag(peerId), consecutiveFailures });
      yakosJournal.jChirp({ nodeId: String(peerId ?? 'unknown'), consecutiveFailures });
      this.karmaModel.recordDokoVerification(peerId, {
        passed: false,
        reason: 'chirp-verification-failed',
        consecutiveFailures,
        source: 'jhilke',
      });
    });

    // Wire KARMA trust level changes → scheduled NPU trust prediction (second opinion)
    this.karmaModel.on('promoted', ({ nodeId, from, to, reason }) => {
      const nid = String(nodeId ?? 'unknown');
      log.info(`☯️ KARMA: Node ${peerTag(nid)} promoted ${from}→${to} (${reason})`);
      yakosJournal.jKarma({ nodeId: nid, from, to, reason });
      // Schedule NPU trust prediction for the promoted node
      const evidence = this.karmaModel.getEvidence(nid);
      if (evidence) {
        this._scheduledTrustPrediction(evidence).then(({ result }) => {
          if (result?.predicted) {
            const agrees = result.predicted === ['UNTRUSTED', 'SEEKING', 'AWAKENED', 'ENLIGHTENED'][to];
            log.debug(`☯️ KARMA NPU: ${result.source} predicts ${result.predicted} (${agrees ? 'agrees' : 'disagrees'} with rule-based ${to})`);
          }
        }).catch(() => { }); // Non-fatal
      }
    });

    this.karmaModel.on('demoted', ({ nodeId, from, to, reason }) => {
      const nid = String(nodeId ?? 'unknown');
      log.warn(`☯️ KARMA: Node ${peerTag(nid)} demoted ${from}→${to} (${reason})`);
      // Schedule NPU trust prediction for the demoted node
      const evidence = this.karmaModel.getEvidence(nid);
      // yakos system journal — the verdict WITH its evidence chain. The trit
      // states are the difference between a debuggable record and a mystery:
      // which sources were POSITIVE(+1)/NEUTRAL(0)/NEGATIVE(-1) when the
      // demotion landed.
      if (evidence?.sources) {
        const s = evidence.sources;
        const trits = Object.entries(s)
          .filter(([, v]) => v && typeof v === 'object' && 'verified' in v)
          .map(([k, v]) => `${k}:${v.verified}`)
          .join(' ');
        yakosJournal.jKarma({ nodeId: nid, from, to, reason, detail: trits || undefined });
      } else {
        yakosJournal.jKarma({ nodeId: nid, from, to, reason });
      }
      if (evidence) {
        this._scheduledTrustPrediction(evidence).then(({ result }) => {
          if (result?.predicted) {
            const agrees = result.predicted === ['UNTRUSTED', 'SEEKING', 'AWAKENED', 'ENLIGHTENED'][to];
            log.debug(`☯️ KARMA NPU: ${result.source} predicts ${result.predicted} (${agrees ? 'agrees' : 'disagrees'} with rule-based ${to})`);
          }
        }).catch(() => { }); // Non-fatal
      }
    });

    log.info('✓ KARMA trust model initialized (SAKSHI → trust assessment pipeline)');

    // Wire KARMA model to mesh for admission decisions
    if (this.mesh) this.mesh.setKarmaModel(this.karmaModel);
  }

  /**
   * Strike enforcement — the reputational consequence layer.
   * Instantiates the strike registry with disk persistence, hands it to the
   * mesh for the admission hard-gate, and wires the DHARMA→STRIKE bridge so
   * severe content violations become standing consequences. One-directional
   * by design: actions flow into standing, never back into content judgment.
   */
  _initStrikeEnforcement() {
    this.strikeRegistry = new StrikeRegistry();

    // Restore persisted strikes — the audit trail is legal-defense-grade
    // and must survive restarts. Mirror the KARMA load idiom.
    const strikesPath = `${this.config?.node?.dataDir || './data'}/strikes.json`;
    if (existsSync(strikesPath)) {
      try {
        this.strikeRegistry.import(JSON.parse(readFileSync(strikesPath, 'utf8')));
        log.info(`⚖️ Strikes restored from ${strikesPath} (${this.strikeRegistry.records.size} records)`);
      } catch (err) {
        log.warn('⚖️ Strike registry restore failed — starting clean (non-fatal)', { err: err.message });
      }
    }
    this._persistStrikes = () => {
      try {
        writeFileSync(strikesPath, JSON.stringify(this.strikeRegistry.export(), null, 2));
      } catch (err) {
        log.warn('⚖️ Strike persistence failed', { err: err.message });
      }
    };

    // The mesh admission gate refuses banned identities at HELLO
    if (this.mesh) this.mesh.setStrikeRegistry(this.strikeRegistry);

    // DHARMA content moderation → strike consequences. Severe violations
    // strike immediately; MEDIUM escalates on repetition; below that is
    // operational, never reputational. Content itself is never persisted —
    // the strike proves the act without distributing the harm.
    this.dharmaModerator = new DharmaModerator(this.config?.dharma || {});
    this.dharmaStrikeBridge = new DharmaStrikeBridge({
      strikeRegistry: this.strikeRegistry,
      onUnresolvable: (ev) => {
        log.warn('⚖️ DHARMA violation with unresolvable identity — surfaced, no strike', {
          categories: ev.categories,
        });
      },
    });
    this.dharmaModerator.on('violation', ({ result, context }) => {
      const disposition = this.dharmaStrikeBridge.handleViolation(result, context);
      if (disposition.strikeIssued) {
        log.warn('⚖️ Strike issued for DHARMA violation', {
          severity: disposition.severity,
          level: disposition.level,
        });
        this._persistStrikes();
      }
    });
    log.info('⚖️ Strike enforcement initialized (registry + DHARMA bridge + admission gate)');
  }

  // =========================================================================
  // TERNARY HARMONIZATION — SST × YPC-27 × 162T × ML unification
  // =========================================================================

  /**
   * Initialize the ternary harmonization stack.
   * Wires together SST-rotated YPC-27 checksums, batch verification,
   * ternary ML inference, and 162T hierarchical addressing.
   * 
   * Call after _initKarma() since it depends on the trust model.
   */
  async _initTernaryHarmonization() {
    log.info('◬ Initializing ternary harmonization stack...');

    // ── 1. 162T Address — derived from persistentId (stable across
    //         code upgrades; nodeId/publicKey rotate every build) ──
    // The persistentId trits occupy the summit tier verbatim — the
    // machine's persistent identity IS its global-routing address.
    let selfPid = null;
    try { selfPid = this.identity.getPersistentId?.() } catch { }
    if (selfPid) {
      this.tritAddress = persistentIdToAddress(selfPid);
    } else {
      // Legacy path: no seed identity (should not happen in production)
      const nodeId = this.identity?.publicKeyHex || crypto.randomBytes(32).toString('hex');
      this.tritAddress = hexIdToAddress(nodeId, { summit: 0 });
    }
    log.info(`◬ 162T address: ${this.tritAddress.toString()}${selfPid ? ' (persistentId-keyed)' : ' (nodeId fallback)'}`);

    // ── 2. Ternary routing table ──
    this.ternaryRouter = new TernaryRoutingTable(this.tritAddress, 6);

    // ── 2a. NPU-resident mirror — MLIR_AIE_TRIBH keeps the table on-tile
    //         via the YakOS MKC bridge (:9995). When the bridge is down the
    //         mirror stays stale and every consumer falls back to the
    //         identical JS path; on recovery it re-syncs automatically.
    this.tribhuj = new TribhujMirror(this.ternaryRouter);
    this.tribhuj.attach();

    // Wire 162T into live routing decisions:
    //   gossip fanout picks tier-diverse peers (NPU-distanced when ready)
    //   NAKPAK circuits pick structurally diverse hops
    //   mesh.sendToPersistentId resolves directed delivery via nextHop
    if (this.gossip) {
      this.gossip.ternaryRouter = this.ternaryRouter;
      this.gossip.tribhuj = this.tribhuj;
    }
    if (this.nakpakRouter) {
      this.nakpakRouter.ternaryRouter = this.ternaryRouter;
    }
    this.mesh.ternaryRouter = this.ternaryRouter;

    // Wire mesh peer connections → ternary routing table
    // Peers' addresses derive from their persistentId (advertised in
    // HELLO identity) — stable across THEIR code upgrades. Falls back
    // to nodeId-derived addressing for peers that don't advertise one.
    this._pidByNodeId = this._pidByNodeId || new Map();
    this.mesh.on('peer-registered', (peerId) => {
      try {
        const peerPid = this.mesh.peers?.get(peerId)?.identity?.persistentId || null;
        const peerAddress = peerPid
          ? persistentIdToAddress(peerPid)
          : hexIdToAddress(peerId);
        this.ternaryRouter.addPeer(peerId, peerAddress);
        if (peerPid) {
          // Bound only if the peer proved pid ownership in handshake
          const bound = this.mesh.peers.get(peerId)?.identity?.persistentIdBound;
          this._pidByNodeId.set(peerId, { pid: peerPid, bound: !!bound });
          if (this._pidByNodeId.size > 512) {
            this._pidByNodeId.delete(this._pidByNodeId.keys().next().value);
          }
        }
        log.debug(`◬ 162T: Added peer ${peerTag(peerId)} (tier distance: ${this.tritAddress.tierDistance(peerAddress)}, pid: ${peerPid ? peerPid.slice(0, 20) + '…' : 'none'})`);
      } catch (err) {
        log.debug(`◬ 162T: Could not add peer address: ${err.message}`);
      }
    });

    this.mesh.on('peer-disconnected', (peerId) => {
      this.ternaryRouter.removePeer(peerId);
    });

    // Wire mesh peer connections → ComputeScheduler mesh awareness
    this.mesh.on('peer-registered', (peerId) => {
      const peer = this.mesh.peers?.get(peerId);
      if (peer?.capabilities) {
        accel.scheduler.addMeshPeer(peerId, peer.capabilities);
      }
    });
    this.mesh.on('peer-disconnected', (peerId) => {
      accel.scheduler.removeMeshPeer(peerId);
    });

    // ── 3. Ternary inference adapter (bridges TRIBHUJ → ONNX) ──
    this.ternaryInference = new TernaryInferenceAdapter(accel.inference);

    // Wire KARMA trust changes → ternary trust classification (second opinion)
    if (this.karmaModel) {
      this.karmaModel.on('promoted', ({ nodeId, to }) => {
        const evidence = this.karmaModel.getEvidence(nodeId);
        if (evidence) {
          this._scheduledTernaryTrustClassification(nodeId, evidence.trustScore || 50)
            .catch(() => { }); // Non-fatal
        }
      });

      this.karmaModel.on('demoted', ({ nodeId, to }) => {
        const evidence = this.karmaModel.getEvidence(nodeId);
        if (evidence) {
          this._scheduledTernaryTrustClassification(nodeId, evidence.trustScore || 50)
            .catch(() => { }); // Non-fatal
        }
      });
    }

    // ── 4. Batch checksum verifier — start auto-flush ──
    // The BatchChecksumVerifier uses ComputeScheduler internally
    log.info(`◬ Batch checksum verifier ready (flush threshold: ${batchChecksumVerifier.batchSize})`);

    log.info('✓ Ternary harmonization stack initialized (YPC27_SST + BatchVerify + TernaryML + 162T)');

    // ═══════════════════════════════════════════════════════════════════════
    // SANGHA — Unified Component Attestation (collective security)
    // ═══════════════════════════════════════════════════════════════════════
    // SANGHA creates cryptographic synapses between components for mutual
    // attestation. Unlike isolation (each stands alone), SANGHA components
    // protect each other — no component can be compromised silently.
    // ═══════════════════════════════════════════════════════════════════════
    log.info('🔗 Initializing SANGHA (collective attestation)...');

    const sangha = getSangha();

    // Bind time source for temporal attestations
    if (this.timeSource) {
      sangha.bindTimeSource(this.timeSource);
    }

    // Register core components with the collective
    // Each component provides a state getter for antibody circulation
    joinSangha(SANGHA_COMPONENT.CRYPTO, accel, () => ({
      initialized: accel.initialized,
      nativeSha3: accel.HW.nativeSha3,
      gpuAvailable: accel.HW.gpuAvailable,
      npuAvailable: accel.HW.npuAvailable,
    }));

    joinSangha(SANGHA_COMPONENT.ORACLE, this.oracle, () => ({
      network: this.oracle?.getNetworkId?.() || 'unknown',
      epoch: this.consensus?.getCurrentEpoch?.() || 0,
      timeSource: this.timeSource?.getSourceType?.() || 'unknown',
    }));

    joinSangha(SANGHA_COMPONENT.MESH, this.mesh, () => ({
      peerId: this.identity?.peerId || 'unknown',
      peerCount: this.mesh?.getPeerCount?.() || 0,
      annexActive: this.mesh?.annex?.enabled || false,
    }));

    joinSangha(SANGHA_COMPONENT.HTTP, this.app, () => ({
      port: this.boundHttpPort || this.config.httpPort,
      routes: this.app?._router?.stack?.length || 0,
    }));

    joinSangha(SANGHA_COMPONENT.IDENTITY, this.identity, () => ({
      peerId: this.identity?.peerId || 'unknown',
      keyAlgorithm: 'ML-DSA-65',
      hasPrivateKey: !!this.identity?.privateKey,
    }));

    // Start the collective (antibody circulation every 5s)
    sangha.start({ circulationIntervalMs: 5000 });

    // Subscribe to collective events
    sangha.on('anomalyDetected', (anomalies) => {
      log.error('🚨 SANGHA: Anomalies detected in component collective', {
        count: anomalies.length,
        types: anomalies.map(a => a.type),
      });
    });

    sangha.on('collectiveResponse', (response) => {
      log.warn('🛡️ SANGHA: Collective response triggered', response);
    });

    this.sangha = sangha;
    log.info('✓ SANGHA initialized (collective attestation active)');

    // ═══════════════════════════════════════════════════════════════════════
    // FS HARDENING — File Integrity with SANGHA-FS Integration
    // ═══════════════════════════════════════════════════════════════════════
    // File guardians protect critical files and join the SANGHA collective.
    // Tampering triggers collective response — no silent compromise possible.
    // ═══════════════════════════════════════════════════════════════════════
    log.info('[FS] Initializing FS Hardening (file guardians)...');

    const fsHardening = getFSHardening(this.dataDir);
    await fsHardening.init();

    // Bind to SANGHA for collective response
    fsHardening.bindSangha(sangha);

    // Register FS as a SANGHA component
    joinSangha('fs', fsHardening, async () => {
      const status = fsHardening.getStatus();
      return {
        guardianCount: status.files.length,
        allLocked: status.files.every(f => f.locked),
        sanghaConnected: status.sanghaConnected,
      };
    });

    // Forward tamper events to SANGHA
    fsHardening.on('tamper', (event) => {
      log.error('[!] FS TAMPER DETECTED - alerting SANGHA', event);
      yakosNotes.notifySecurityAlert({
        kind: 'tamper',
        summary: 'Filesystem tampering detected — SANGHA alerted',
        detail: event?.path || event?.type,
      }).catch(() => {});
      // The collective will respond via anomalyDetected event
    });

    // Start periodic verification (30s interval)
    fsHardening.start(30000);

    this.fsHardening = fsHardening;

    // REGENERATIVE SELF-HEAL — wire the identity subsystem's live-truth
    // rewrite paths into the guardians' tamper response (2026-12-05).
    // Detection is never suppressed: tamper events still emit, alert, and
    // ride to SANGHA — but the file heals from the running node's own truth
    // instead of storming alerts until the next restart. Rate-limited inside
    // the guardian; a persistent writer surfaces as exhaust, not silence.
    try {
      if (this.identity?.machineSeed?._updateSeedFile) {
        fsHardening.registerRegenerator('data/machine-seed.json',
          () => this.identity.machineSeed._updateSeedFile());
      }
      if (this.identity?.repersistIdentity) {
        fsHardening.registerRegenerator('data/node-key.json',
          () => this.identity.repersistIdentity());
      }
    } catch (err) {
      log.warn('regenerator wiring failed — guardians remain in alert-only mode', { error: err.message });
    }
    log.info('✓ FS Hardening initialized', { guardians: fsHardening.getStatus().files.length });

    // ═══════════════════════════════════════════════════════════════════════
    // MEMORY SAFETY — Circulating Canaries
    // ═══════════════════════════════════════════════════════════════════════
    // Canaries are strategically-placed memory regions with known content.
    // During SANGHA circulation, canaries are checksummed and attested.
    // Corruption (buffer overflow, use-after-free) is detected in one cycle.
    // ═══════════════════════════════════════════════════════════════════════
    log.info('[MEM] Initializing Memory Safety (circulating canaries)...');

    const memorySafety = getMemorySafety();
    memorySafety.init();

    // Bind to SANGHA for collective response
    memorySafety.bindSangha(sangha);

    // Register as SANGHA component
    joinSangha('memory', memorySafety, async () => {
      return memorySafety.getState();
    });

    // Forward corruption events
    memorySafety.on('corruption', (corruptions) => {
      log.error('[!] MEMORY CORRUPTION - alerting SANGHA', { count: corruptions.length });
    });

    // Start monitoring (sync with SANGHA circulation)
    memorySafety.start(5000);

    this.memorySafety = memorySafety;
    log.info('✓ Memory Safety initialized', {
      canaries: memorySafety.getStatus().heapCanaries +
        memorySafety.getStatus().closureCanaries +
        memorySafety.getStatus().nativeCanaries,
    });

    // ═══════════════════════════════════════════════════════════════════════
    // TEMPORAL CODE SIGNING — GPS-bound signatures with auto-expiry
    // ═══════════════════════════════════════════════════════════════════════
    // Traditional code signing: sign once, valid forever (until compromise).
    // Temporal signing: signatures BREATHE — bound to GPS time, auto-expire.
    //
    // This forces:
    // - Regular re-attestation of releases
    // - Leaked/stolen signatures become useless after expiry
    // - Nodes reject code signed outside the trust window
    // ═══════════════════════════════════════════════════════════════════════
    log.info('[SIGN] Initializing Temporal Code Signing...');

    const temporalSigner = getTemporalSigner({
      timeSource: this.timeSource,
      networkId: this.genesisNetwork?.networkId || 'yakmesh',
    });

    // Bind GPS time source if available
    if (this.timeSource) {
      temporalSigner.bindTimeSource(this.timeSource);
    }

    // Register as SANGHA component (signer participates in collective)
    joinSangha('sign', temporalSigner, async () => {
      return temporalSigner.getStatus();
    });

    this.temporalSigner = temporalSigner;
    log.info('✓ Temporal Signing initialized', temporalSigner.getStatus());

    // ═══════════════════════════════════════════════════════════════════════
    // KARMA RATE LIMITER — Trust-adaptive rate limiting + input validation
    // ═══════════════════════════════════════════════════════════════════════
    // Traditional rate limiting: Fixed thresholds for everyone.
    // KARMA-adaptive: Throughput scales with earned reputation.
    //
    // - Unknown peers: 10 req/min (strict)
    // - Hostile (KARMA 0-10): 2 req/min (almost blocked)
    // - Low (KARMA 11-30): 25 req/min
    // - Medium (KARMA 31-60): 50 req/min
    // - High (KARMA 61-85): 100 req/min
    // - Excellent (KARMA 86-100): 200 req/min
    //
    // This creates economic incentive: good behavior → higher throughput.
    // ═══════════════════════════════════════════════════════════════════════
    log.info('[RATE] Initializing KARMA Rate Limiter...');

    const rateLimiter = getKarmaRateLimiter();

    // Bind to KARMA trust model for reputation lookups — rate limiter calls
    // getTrustScore(peerId) → 0-100; KarmaTrustModel exposes getTrustLevel().
    if (this.karmaModel) {
      rateLimiter.bindKarmaTrust({
        getTrustScore: (id) => this.karmaModel.getTrustLevel(id)?.score ?? -1,
      });
    }

    // Bind to SANGHA for collective response
    rateLimiter.bindSangha(sangha);

    // Register as SANGHA component
    joinSangha('rate', rateLimiter, async () => {
      return rateLimiter.getState();
    });

    // Forward block events
    rateLimiter.on('blocked', ({ peerId, reason }) => {
      log.warn('[BLOCKED] Peer rate-limited', { peerId: peerId.slice(0, 16), reason });
    });

    // Periodic cleanup of stale buckets
    setInterval(() => rateLimiter.cleanup(), 300000); // Every 5 minutes

    this.rateLimiter = rateLimiter;
    log.info('✓ KARMA Rate Limiter initialized', rateLimiter.getStatus());

    // ═══════════════════════════════════════════════════════════════════════
    // SECURE CONFIG — Oracle-attested configuration management
    // ═══════════════════════════════════════════════════════════════════════
    // Traditional secure defaults: Ship with good defaults, hope they stick.
    // Oracle-attested config: Configuration is hashed and cryptographically
    // verified. Any deviation from the secure profile is detected.
    //
    // Profiles:
    // - PARANOID: Maximum security, minimal attack surface
    // - HARDENED: Production-ready security (default)
    // - STANDARD: Balanced security
    // - DEVELOPMENT: Relaxed for local dev (warnings only)
    // ═══════════════════════════════════════════════════════════════════════
    log.info('[CFG] Initializing Secure Config...');

    const secureConfig = getSecureConfig(); // Uses YAKMESH_SECURITY_PROFILE env or HARDENED

    // Bind to SANGHA for collective verification
    secureConfig.bindSangha(sangha);

    // Register as SANGHA component
    joinSangha('config', secureConfig, async () => {
      return secureConfig.getState();
    });

    // Forward deviation events
    secureConfig.on('deviation', ({ profileLevel, deviations }) => {
      log.warn('[WARN] Config deviation from secure profile', {
        profile: profileLevel,
        deviations: deviations.length,
      });
    });

    this.secureConfig = secureConfig;
    log.info('✓ Secure Config initialized', secureConfig.getStatus());
  }

  // =========================================================================
  // SCHEDULED WORKLOADS — route ML inference through ComputeScheduler
  // =========================================================================

  /**
   * Schedule a ternary trust classification through the compute scheduler.
   * Routes KARMA trust scores through the TernaryInferenceAdapter for
   * SST-family-aware classification (NEGATIVE/NEUTRAL/POSITIVE mapping).
   * 
   * NORMAL priority — enrichment task, not security-critical path.
   *
   * @param {string} nodeId — peer to classify
   * @param {number} trustScore — 0-100 trust score from KARMA
   * @returns {Promise<{ outcome, device, result, execMs, waitMs }>}
   */
  _scheduledTernaryTrustClassification(nodeId, trustScore) {
    const executor = () => this.ternaryInference.classifyTrust(trustScore);
    return accel.scheduler.submit({
      type: 'ternary-trust',
      priority: accel.Priority.NORMAL,
      affinity: accel.Affinity.NPU_PREFERRED,
      timeoutMs: 2000,
      inputSize: 4,
      executors: { npu: executor, gpu: executor, cpu: executor },
    });
  }

  /**
   * Schedule a batch YPC-27 checksum verification via the compute scheduler.
   * Wraps the BatchChecksumVerifier for protocol-level packet integrity.
   * 
   * HIGH priority — checksum verification is integrity-critical.
   *
   * @param {string} domain — protocol domain (e.g., 'STUPA', 'NAKPAK')
   * @param {string} nodeId — peer node ID for seed derivation
   * @param {Uint8Array} data — packet data to verify
   * @param {Object} checksum — expected checksum from wire
   * @returns {Promise<boolean>}
   */
  async _scheduledChecksumVerify(domain, nodeId, data, checksum) {
    return batchChecksumVerifier.enqueue(domain, nodeId, data, checksum);
  }

  /**
   * Schedule a PRAHARI entropy quality check through the compute scheduler.
   * CRITICAL priority — entropy degradation is a security emergency.
   *
   * @param {Uint8Array} data — raw bytes to score
   * @returns {Promise<{ outcome, device, result, execMs, waitMs }>}
   */
  _scheduledEntropyCheck(data) {
    const executor = () => prahari.scoreEntropy(data);
    return accel.scheduler.submit({
      type: 'entropy-sentinel',
      priority: accel.Priority.CRITICAL,
      affinity: accel.Affinity.NPU_PREFERRED,
      timeoutMs: 2000,
      inputSize: data?.length || 256,
      executors: { npu: executor, gpu: executor, cpu: executor },
    });
  }

  /**
   * Schedule a SAKSHI anomaly assessment through the compute scheduler.
   * HIGH priority — anomaly detection is security-sensitive.
   *
   * @param {string} nodeId — peer to assess
   * @param {Object} context — additional context features for the ONNX model
   * @returns {Promise<{ outcome, device, result, execMs, waitMs }>}
   */
  _scheduledAnomalyAssessment(nodeId, context = {}) {
    const executor = () => this.velocityMonitor.assessNode(nodeId, context);
    return accel.scheduler.submit({
      type: 'sakshi-anomaly',
      priority: accel.Priority.HIGH,
      affinity: accel.Affinity.NPU_PREFERRED,
      timeoutMs: 3000,
      inputSize: 48,   // 12 × float32
      executors: { npu: executor, gpu: executor, cpu: executor },
    });
  }

  /**
   * Schedule a KARMA trust prediction through the compute scheduler.
   * HIGH priority — trust decisions affect network security.
   *
   * @param {Object} evidence — KarmaEvidence instance
   * @returns {Promise<{ outcome, device, result, execMs, waitMs }>}
   */
  _scheduledTrustPrediction(evidence) {
    const executor = () => this.karmaModel.predictTrustLevel(evidence);
    return accel.scheduler.submit({
      type: 'karma-trust',
      priority: accel.Priority.HIGH,
      affinity: accel.Affinity.NPU_PREFERRED,
      timeoutMs: 3000,
      inputSize: 56,   // 14 × float32
      executors: { npu: executor, gpu: executor, cpu: executor },
    });
  }

  /**
   * Schedule batch ML-DSA-65 signature verification through the scheduler.
   * HIGH priority — signature verification is security-critical.
   *
   * @param {Uint8Array} signature
   * @param {Uint8Array} message
   * @param {Uint8Array} publicKey
   * @returns {Promise<{ outcome, device, result, execMs, waitMs }>}
   */
  _scheduledBatchVerify(signature, message, publicKey) {
    const executor = () => accel.batchVerify.enqueue(signature, message, publicKey);
    return accel.scheduler.submit({
      type: 'batch-verify',
      priority: accel.Priority.HIGH,
      affinity: accel.Affinity.GPU_PREFERRED,
      timeoutMs: 5000,
      inputSize: (signature?.length || 0) + (message?.length || 0) + (publicKey?.length || 0),
      executors: { gpu: executor, npu: executor, cpu: executor },
    });
  }

  /**
   * Start periodic scheduled workloads that exercise the compute scheduler.
   * Called once during boot after all subsystems are initialized.
   */
  _startScheduledWorkloads() {
    // ── Periodic entropy health check (every 30s) ──
    // Generates fresh random bytes and scores them through STEADYWATCH sentinel.
    // Detects entropy source degradation before it impacts ANNEX keygen.
    this._entropyCheckTimer = setInterval(async () => {
      try {
        const sample = crypto.randomBytes(256);
        const { result } = await this._scheduledEntropyCheck(sample);
        if (result && result.score < 0.6) {
          log.warn(`⚠️ PRAHARI: Entropy quality degraded (score=${result.score.toFixed(3)}, verdict=${result.verdict})`);
        }
      } catch (err) {
        // Scheduler rejection (queue full) is fine — non-fatal
        if (err?.outcome !== 'rejected') {
          log.debug(`Entropy check error: ${err.message || err.reason || 'unknown'}`);
        }
      }
    }, 30_000);
    if (this._entropyCheckTimer.unref) this._entropyCheckTimer.unref();

    // ── Periodic peer assessment sweep (every 60s) ──
    // Deep-assesses the 5 most active peers via SAKSHI anomaly model.
    // Catches slow-burn attacks that velocity z-scores alone miss.
    this._peerAssessTimer = setInterval(async () => {
      if (!this.velocityMonitor || !this.mesh) return;
      const peers = this.mesh.getPeers ? this.mesh.getPeers() : [];
      // Assess up to 5 peers per sweep — don't flood the scheduler
      const batch = peers.slice(0, 5);
      for (const peerId of batch) {
        try {
          const karmaEvidence = this.karmaModel?.getEvidence(peerId);
          const context = {
            karmaScore: karmaEvidence?.trustScore ? karmaEvidence.trustScore / 100 : 0.5,
            uptimePercent: 0.5,
            networkAgeDays: karmaEvidence ? (aguwa.now() - (karmaEvidence.firstSeen || aguwa.now())) / 86400000 : 0,
          };
          const { result } = await this._scheduledAnomalyAssessment(peerId, context);
          if (result && result.anomalyScore > 0.7) {
            log.warn(`👁️ SAKSHI: High anomaly score for ${peerTag(peerId)} (score=${result.anomalyScore.toFixed(3)}, source=${result.source})`);
          }
        } catch {
          // Non-fatal — scheduler may have rejected the task
        }
      }
    }, 60_000);
    if (this._peerAssessTimer.unref) this._peerAssessTimer.unref();

    log.info('✓ Scheduled workloads: entropy-sentinel(30s) + peer-assessment(60s) via ComputeScheduler');
  }

  /**
   * Initialize KOMM WebSocket upgrade on the HTTP server
   * Provides real-time KATHA messages and VANI signaling over WS.
   * 
   * Clients connect to:
   *   ws://host:port/komm/ws — unified KOMM channel
   *   Messages are JSON: { type: 'katha:event'|'katha:typing'|'vani:signal'|..., data: {...} }
   */
  _initKommWebSocket() {
    if (!this.http || !this.kathaHub) return;

    this.kommWss = new WebSocketServer({ noServer: true, maxPayload: 1048576 }); // 1MB max message size

    // Per-client ANNEX sessions for PQ encryption
    const kommAnnexSessions = new Map(); // ws → ServerAnnexSession

    /**
     * secureSend — encrypt outbound KOMM messages via ANNEX when session exists
     */
    const secureSend = (ws, data) => {
      if (ws.readyState !== 1) return; // OPEN
      const session = kommAnnexSessions.get(ws);
      if (session && !session.isExpired()) {
        session.encrypt(typeof data === 'string' ? data : JSON.stringify(data))
          .then((encrypted) => {
            if (ws.readyState === 1) {
              ws.send(JSON.stringify({ type: ANNEX_HANDSHAKE_TYPE.ENCRYPTED, payload: encrypted }));
            }
          })
          .catch(() => {
            // Encryption failed — drop message (no plaintext fallback)
            log.warn('KOMM ANNEX encrypt failed — message dropped');
          });
      } else {
        // No ANNEX session yet — send plaintext (only during handshake/migration)
        ws.send(typeof data === 'string' ? data : JSON.stringify(data));
      }
    };

    // Handle upgrade requests for /komm/ws path
    this.http.on('upgrade', (request, socket, head) => {
      // Catch TCP errors on the raw socket during upgrade — prevents
      // ECONNRESET from bubbling up as an uncaught exception
      socket.on('error', (err) => {
        log.debug('Upgrade socket error (benign)', { code: err.code, msg: err.message });
      });

      const url = new URL(request.url, `http://${request.headers.host}`);

      if (url.pathname === '/komm/ws') {
        this.kommWss.handleUpgrade(request, socket, head, (ws) => {
          this.kommWss.emit('connection', ws, request);
        });
      } else {
        // Not our path — let other upgrade handlers (mesh WS) deal with it
        // If no handler, the socket just hangs. Destroy it if unhandled.
      }
    });

    // Track connected KOMM WebSocket clients
    const kommClients = new Set();

    // Dashboard-subscribed clients (subset of kommClients)
    const dashboardSubscribers = new Set();

    this.kommWss.on('connection', (ws, request) => {
      kommClients.add(ws);
      log.debug('📡 KOMM WS client connected');

      ws.on('close', () => {
        kommClients.delete(ws);
        dashboardSubscribers.delete(ws);
        // Destroy ANNEX session on close — zero key material
        const session = kommAnnexSessions.get(ws);
        if (session) { session.destroy(); kommAnnexSessions.delete(ws); }
        log.debug('📡 KOMM WS client disconnected');
      });

      ws.on('error', (err) => {
        log.warn({ code: err.code, message: err.message }, 'KOMM WebSocket error');
        kommClients.delete(ws);
        dashboardSubscribers.delete(ws);
        const session = kommAnnexSessions.get(ws);
        if (session) { session.destroy(); kommAnnexSessions.delete(ws); }
      });

      // Handle incoming messages from client
      ws.on('message', (raw) => {
        try {
          const msg = JSON.parse(raw.toString());

          // ── ANNEX handshake layer (before any application logic) ──
          if (msg.type === ANNEX_HANDSHAKE_TYPE.PUBLIC_KEY) {
            const session = new ServerAnnexSession({
              sessionId: msg.sessionId,
              clientId: msg.clientId || 'komm-client',
              serverId: peerTag(this.identity.identity.nodeId),
            });
            session.handlePublicKey(msg.publicKey).then((ciphertext) => {
              kommAnnexSessions.set(ws, session);
              ws.send(JSON.stringify({
                type: ANNEX_HANDSHAKE_TYPE.ENCAPSULATED,
                ciphertext,
                serverId: peerTag(this.identity.identity.nodeId),
                sessionId: msg.sessionId,
              }));
              log.debug('📡 KOMM ANNEX handshake complete (ML-KEM-768)');
            }).catch((err) => {
              log.warn({ err: err?.message }, 'KOMM ANNEX handshake failed');
              session.destroy();
            });
            return;
          }

          if (msg.type === ANNEX_HANDSHAKE_TYPE.REKEY_ACK) {
            const session = kommAnnexSessions.get(ws);
            if (session) {
              session.rekey(msg.publicKey).then((ciphertext) => {
                // ML-KEM ciphertext is safe over plaintext — client needs it
                // to decapsulate the new key it just offered.
                ws.send(JSON.stringify({
                  type: ANNEX_HANDSHAKE_TYPE.REKEYED,
                  ciphertext,
                  sessionId: session.sessionId,
                }));
                log.debug('📡 KOMM ANNEX rekeyed');
              }).catch((err) => {
                log.warn({ err: err?.message }, 'KOMM ANNEX rekey failed');
              });
            }
            return;
          }

          if (msg.type === ANNEX_HANDSHAKE_TYPE.ENCRYPTED) {
            const session = kommAnnexSessions.get(ws);
            if (!session) return;
            session.decrypt(msg.payload).then((plaintext) => {
              const decrypted = JSON.parse(plaintext);
              // Check if rekey needed
              if (session.isNearingExpiry()) {
                secureSend(ws, { type: 'annex:rekey', reason: 'threshold' });
              }
              this._handleKommWsMessage(decrypted, ws, secureSend);
            }).catch(() => {
              secureSend(ws, { error: 'Invalid message' });
            });
            return;
          }

          // Plaintext fallback (backward compat during migration)
          this._handleKommWsMessage(msg, ws, secureSend);
        } catch {
          secureSend(ws, { error: 'Invalid message' });
        }
      });

      // Send welcome (may be plaintext if ANNEX not yet established)
      secureSend(ws, {
        type: 'welcome',
        nodeId: peerTag(this.identity.identity.nodeId),
        capabilities: ['katha', 'vani', 'yurt', 'dashboard', 'servers'],
      });
    });

    // Broadcast helper — now encrypts per-client via ANNEX
    const broadcastKomm = (type, data) => {
      const payload = { type, data, ts: aguwa.now() };
      for (const client of kommClients) {
        secureSend(client, payload);
      }
    };

    // ── Dashboard push infrastructure ──────────────────────────────────

    /**
     * Gather a full dashboard snapshot — same data the HTTP dashboard polls
     * Returns { node, peers, metrics, gossip, discovered }
     */
    const gatherDashboardSnapshot = () => {
      const startTime = this._startTime || aguwa.now();
      const uptime = Math.floor((aguwa.now() - startTime) / 1000);

      // Build lightweight metrics (mirrors /metrics endpoint)
      const oracleInfo = this.oracle ? (() => {
        let integrity;
        try {
          integrity = this.oracle.verifySelfIntegrity();
        } catch (err) {
          // INTEGRITY VIOLATION — report it, don't 500 the route. A dev
          // tree with uncommitted edits legitimately trips the seal.
          return { status: 'compromised', valid: false, error: err.message };
        }
        return {
          status: integrity.valid ? 'healthy' : 'compromised',
          valid: integrity.valid,
          networkName: this.genesisNetwork?.networkName || null,
          networkId: this.genesisNetwork?.networkId || null,
          fingerprint: this.genesisNetwork?.fingerprint || null,
          verifiedPeers: this.codeProof?.getVerifiedPeers()?.length || 0,
        };
      })() : null;

      const websiteInfo = this.websiteAdapter ? {
        status: this.websiteAdapter.manifests.size > 0 ? 'active' : 'empty',
        websites: this.websiteAdapter.manifests.size,
        uniqueSites: this.websiteAdapter.domains.size || 1,
        domains: this.websiteAdapter.domains.size,
        filesServed: this.websiteAdapter.stats.filesServed,
        bytesServed: this.websiteAdapter.stats.bytesServed,
        publisherDoko: this.websiteAdapter.publisherDoko || null,
      } : { status: 'uninitialized' };

      const cryptoInfo = this._cryptoSummary || {
        levelName: 'NIST Level 3',
        signatureAlgorithm: 'ML-DSA-65',
        backupSignatureAlgorithm: 'SLH-DSA-SHA2-192f',
        kemAlgorithm: 'ML-KEM-768',
        classicalSecurity: '192-bit',
        quantumSecurity: '128-bit',
        routingSecurity: '256-bit (162T)',
        nistStandards: ['FIPS 203 (ML-KEM)', 'FIPS 204 (ML-DSA)', 'FIPS 205 (SLH-DSA)'],
      };

      // Time source info
      let timeInfo = null;
      if (this.timeSource) {
        const status = this.timeSource.getStatus();
        timeInfo = {
          trustLevel: status.trustLevel,
          stratum: status.stratum,
          phaseTolerance: status.phaseTolerance,
          hasAtomicTime: this.timeSource.hasAtomicTime(),
          hasHighPrecisionTime: this.timeSource.hasHighPrecisionTime(),
        };
      }

      // NAMCHE security gate status
      let namcheInfo = null;
      if (this.namcheGateway) {
        namcheInfo = this.namcheGateway.getStatus();
      } else {
        namcheInfo = { gates: GATE_NAMES, status: 'uninitialized', gateCount: 7 };
      }

      // DOKO identity status — dashboard contract (status/count/verified/
      // types[]) over the raw stats (total/byType) which ride along.
      let dokoInfo = null;
      if (this.dokoRegistry) {
        const stats = this.dokoRegistry.getStats();
        dokoInfo = {
          ...stats,
          status: 'active',
          count: stats.total,
          types: Object.keys(stats.byType || {}).filter(t => stats.byType[t] > 0),
        };
      } else {
        dokoInfo = { status: 'uninitialized', types: Object.keys(DOKOTypes) };
      }

      // Compute Triad — measured hardware + acceleration state (3.5.x)
      let accelInfo = null;
      try { accelInfo = accel.getStatus(); } catch { }

      // SEVA shared compute — loaded model slots + served work
      let sevaInfo = null;
      try { sevaInfo = this.seva?.getStats?.() || null; } catch { }

      // AGUWA mesh consensus — order parameter + ACT coordination state
      let aguwaInfo = null;
      try {
        aguwaInfo = {
          orderParameter: aguwa.orderParameter(),
          actEpochBuffer: aguwa.getACTEpochBuffer?.() ?? null,
          epoch: avothBridge.currentEpoch?.() ?? null,
          pendingACT: this._pendingACTProposal || null,
        };
      } catch { }

      // AVOTH bridge — pq-bridge hourglass availability
      let avothInfo = null;
      try {
        avothInfo = {
          available: avothBridge.lastKnownAvailable?.() ?? null,
          epoch: avothBridge.currentEpoch?.() ?? null,
        };
      } catch { }

      // KARMA trust model — self level + store summary
      let karmaInfo = null;
      try { karmaInfo = this.karmaModel?.getStats?.() || null; } catch { }

      return {
        node: this.identity.getPublicIdentity(),
        peers: this.mesh.getPeers(),
        metrics: {
          node: {
            id: this.identity?.identity?.nodeId || null,
            name: this.config?.node?.name || 'unknown',
            version: PKG_VERSION,
            uptime,
            uptimeFormatted: formatUptime(uptime),
          },
          crypto: cryptoInfo,
          oracle: oracleInfo,
          website: websiteInfo,
          time: timeInfo,
          security: {
            namche: namcheInfo,
            doko: dokoInfo,
          },
          accel: accelInfo,
          seva: sevaInfo,
          aguwa: aguwaInfo,
          avoth: avothInfo,
          karma: karmaInfo,
          supervised: process.env.YAKMESH_SUPERVISED === '1',
        },
        gossip: this.gossip.getStats(),
        discovered: this.gossip.getKnownPeers(),
      };
    };

    /**
     * Push dashboard:update to all subscribed clients.
     * Debounced — event-triggered pushes coalesce within 2 s window.
     */
    let _dashPushTimer = null;
    const pushDashboardUpdate = (immediate = false) => {
      if (dashboardSubscribers.size === 0) return;

      const send = () => {
        _dashPushTimer = null;
        if (dashboardSubscribers.size === 0) return;
        const snapshot = gatherDashboardSnapshot();
        const payload = { type: 'dashboard:update', data: snapshot, ts: aguwa.now() };
        for (const sub of dashboardSubscribers) {
          secureSend(sub, payload);
        }
      };

      if (immediate) {
        if (_dashPushTimer) { clearTimeout(_dashPushTimer); _dashPushTimer = null; }
        send();
      } else {
        // Debounce: coalesce rapid events into one push
        if (!_dashPushTimer) {
          _dashPushTimer = setTimeout(send, 2000);
        }
      }
    };

    // Store references for use in _handleKommWsMessage
    this._dashboardSubscribers = dashboardSubscribers;
    this._pushDashboardUpdate = pushDashboardUpdate;
    this._gatherDashboardSnapshot = gatherDashboardSnapshot;

    // Wire KATHA events → WS broadcast
    if (this.kathaHub) {
      this.kathaHub.on?.('message', (msg) => broadcastKomm('katha:message', msg));
      this.kathaHub.on?.('typing', (data) => broadcastKomm('katha:typing', data));
      this.kathaHub.on?.('reaction', (data) => broadcastKomm('katha:reaction', data));
    }

    // Wire VANI signals → WS broadcast
    if (this.vaniHub) {
      this.vaniHub.on?.('signal', (signal) => broadcastKomm('vani:signal', signal));
      this.vaniHub.on?.('callStateChanged', (state) => broadcastKomm('vani:callState', state));
    }

    // Wire YURT room events → WS broadcast
    if (this.yurtHub) {
      this.yurtHub.on?.('roomRegistered', (room) => broadcastKomm('yurt:registered', room));
      this.yurtHub.on?.('roomUnregistered', (room) => broadcastKomm('yurt:unregistered', room));
    }

    // Also broadcast gossip-received KATHA/VANI events
    if (this.mesh) {
      this.mesh.on('rumor', (topic, data, origin) => {
        if (topic === 'katha:event' || topic === 'katha:typing' ||
          topic === 'vani:signal') {
          broadcastKomm(topic, data);
        }
      });
    }

    // ── Wire mesh events → dashboard push (debounced) ──────────────────
    if (this.mesh) {
      this.mesh.on('peer-registered', () => pushDashboardUpdate());
      this.mesh.on('peer-disconnected', () => pushDashboardUpdate());
    }

    // 10 s heartbeat — keeps dashboards fresh even when nothing changes
    setInterval(() => pushDashboardUpdate(true), 10_000);

    log.info('✓ KOMM WebSocket initialized at /komm/ws (ANNEX PQ-encrypted, dashboard push)');
  }

  /**
   * Handle incoming KOMM WS messages from clients
   */
  async _handleKommWsMessage(msg, ws, secureSend) {
    const { type, data } = msg;

    switch (type) {
      // ══════════════════════════════════════════════════════════════════
      // KATHA (Chat) Handlers
      // ══════════════════════════════════════════════════════════════════

      case 'katha:auth':
        // Client authentication — store username for this connection
        ws._kathaUser = {
          username: msg.username || data?.username || 'anon',
          userId: msg.userId || data?.userId || `user_${aguwa.now()}`,
          clientType: msg.clientType || 'web',
        };
        secureSend(ws, {
          type: 'katha:auth-ok',
          userId: ws._kathaUser.userId,
          username: ws._kathaUser.username,
        });
        log.debug(`📡 KOMM client authenticated: ${ws._kathaUser.username}`);
        break;

      case 'katha:list-channels':
        // Return list of channels
        const channels = [];
        if (this.kathaHub?.channels) {
          for (const [id, channel] of this.kathaHub.channels) {
            channels.push({
              id,
              name: channel.name || id,
              type: channel.type || 'text',
              memberCount: channel.members?.size || 0,
            });
          }
        }
        // Add default channels if none exist
        if (channels.length === 0) {
          channels.push(
            { id: 'general', name: 'general', type: 'text', memberCount: 1 },
            { id: 'random', name: 'random', type: 'text', memberCount: 0 },
          );
        }
        secureSend(ws, { type: 'katha:channels', channels });
        break;

      case 'katha:join':
        // Join a channel
        const channelId = data?.channelId || msg.channelId;
        if (channelId && this.kathaHub?.join) {
          this.kathaHub.join(channelId, ws._kathaUser);
        }
        // Get channel messages
        const channel = this.kathaHub?.channels?.get(channelId);
        const messages = channel?.getMessages?.({ limit: 50 }) || [];
        const members = channel?.members ? Array.from(channel.members.values()) : [];
        secureSend(ws, {
          type: 'katha:joined',
          channelId,
          messages,
          members,
        });
        break;

      case 'katha:send':
        // Process and broadcast chat message
        const sendData = {
          channelId: data.channelId,
          messageId: data.messageId || `msg_${aguwa.now()}_${Math.random().toString(36).slice(2)}`,
          userId: ws._kathaUser?.userId || data.userId,
          username: ws._kathaUser?.username || data.username,
          content: data.content,
          timestamp: new Date().toISOString(),
          type: data.type || 'katha:text',
        };

        // DHARMA content gate — severe harm is refused before it ever
        // reaches the channel. The violation event inside checkContent
        // already fed the strike bridge; what happens HERE is only the
        // delivery decision. BLOCK never reaches the wire; FLAG rides
        // marked for host review; WARN delivers with a warning to the
        // sender. Content judgment is identity-blind — the strike layer
        // is where standing consequences live, not here.
        if (this.dharmaModerator && typeof sendData.content === 'string') {
          const moderation = await this.dharmaModerator.checkContent(sendData.content, {
            userId: sendData.userId,
            nodeId: sendData.userId,  // chatters are mesh identities — there is no chat outside a node
            roomId: sendData.channelId,
          }).catch(() => null);
          if (moderation && moderation.action === 'block') {
            secureSend(ws, {
              type: 'katha:error',
              messageId: sendData.messageId,
              error: 'Message rejected by content policy',
            });
            break;
          }
          if (moderation && moderation.action === 'flag') {
            sendData.flagged = true;
          }
          if (moderation && moderation.action === 'warn') {
            secureSend(ws, {
              type: 'katha:warning',
              messageId: sendData.messageId,
              warning: 'Content warning: this message may violate community standards',
            });
          }
        }

        // Store message (if kathaHub supports it)
        if (this.kathaHub?.send) {
          this.kathaHub.send(sendData);
        }

        // Broadcast to all KOMM clients (including sender for confirmation)
        this.kommWss.clients.forEach(client => {
          if (client.readyState === WebSocket.OPEN && client._kathaUser) {
            client.send(JSON.stringify({ type: 'katha:message', data: sendData }));
          }
        });
        break;

      case 'katha:typing':
        // Broadcast typing indicator to channel members
        const typingData = {
          channelId: data.channelId,
          userId: ws._kathaUser?.userId || data.userId,
          username: ws._kathaUser?.username || data.username,
          isTyping: data.isTyping !== false,
        };

        if (this.kathaHub?.setTyping) {
          this.kathaHub.setTyping(typingData);
        }

        // Broadcast to all KOMM clients in the same channel (except sender)
        this.kommWss.clients.forEach(client => {
          if (client !== ws && client.readyState === WebSocket.OPEN && client._kathaUser) {
            client.send(JSON.stringify({ type: 'katha:typing', data: typingData }));
          }
        });
        break;

      case 'katha:reaction':
        // Toggle reaction on a message
        const reactionData = {
          channelId: data.channelId,
          messageId: data.messageId,
          emoji: data.emoji,
          userId: ws._kathaUser?.userId || data.userId,
        };

        // Store reaction (if kathaHub supports it)
        if (this.kathaHub?.toggleReaction) {
          this.kathaHub.toggleReaction(reactionData);
        }

        // Broadcast to all KOMM clients (including sender for confirmation)
        this.kommWss.clients.forEach(client => {
          if (client.readyState === WebSocket.OPEN && client._kathaUser) {
            client.send(JSON.stringify({ type: 'katha:reaction', data: reactionData }));
          }
        });
        break;

      // ══════════════════════════════════════════════════════════════════
      // YURT (Rooms) Handlers  
      // ══════════════════════════════════════════════════════════════════

      case 'yurt:browse':
        // Browse available rooms
        const rooms = [];
        if (this.yurtHub?.directory?.entries) {
          for (const [id, entry] of this.yurtHub.directory.entries) {
            rooms.push({
              id,
              name: entry.name || id,
              description: entry.description || '',
              memberCount: entry.memberCount || 0,
              isPublic: entry.isPublic !== false,
            });
          }
        }
        secureSend(ws, { type: 'yurt:rooms', rooms });
        break;

      // ══════════════════════════════════════════════════════════════════
      // VANI (Voice/Video) Handlers
      // ══════════════════════════════════════════════════════════════════

      case 'vani:signal':
        if (this.vaniHub?.signal) {
          this.vaniHub.signal(data);
        }
        break;

      case 'vani:call':
        if (this.vaniHub?.initiateCall) {
          this.vaniHub.initiateCall(data).then(result => {
            secureSend(ws, { type: 'vani:callResult', data: result });
          }).catch(() => { });
        }
        break;

      // ══════════════════════════════════════════════════════════════════
      // General
      // ══════════════════════════════════════════════════════════════════

      case 'dashboard:subscribe':
        // Register this client for real-time dashboard pushes
        if (this._dashboardSubscribers) {
          this._dashboardSubscribers.add(ws);
          log.debug('📡 Dashboard subscriber registered');
          // Send an immediate full snapshot
          const snapshot = this._gatherDashboardSnapshot();
          secureSend(ws, { type: 'dashboard:update', data: snapshot, ts: aguwa.now() });
        }
        break;

      case 'dashboard:unsubscribe':
        if (this._dashboardSubscribers) {
          this._dashboardSubscribers.delete(ws);
          log.debug('📡 Dashboard subscriber removed');
        }
        break;

      case 'ping':
        secureSend(ws, { type: 'pong', ts: aguwa.now() });
        break;

      // ══════════════════════════════════════════════════════════════════
      // SERVER DIRECTORY — C2C Lighthouse (query via encrypted WS)
      // ══════════════════════════════════════════════════════════════════

      case 'servers:query': {
        // Query the C2C server directory
        if (!this.serverDirectory) {
          secureSend(ws, { type: 'servers:list', servers: [], stats: {}, serverTime: aguwa.now() });
          break;
        }
        const status = data?.status || null;
        const limit = data?.limit || 100;
        const directory = this.serverDirectory.getDirectory({ status, limit });
        const stats = this.serverDirectory.getStats();
        secureSend(ws, { type: 'servers:list', servers: directory, stats, serverTime: aguwa.now() });
        break;
      }

      case 'servers:detail': {
        // Get single server detail
        const nodeId = data?.nodeId;
        if (!nodeId || !this.serverDirectory) {
          secureSend(ws, { type: 'servers:detail', server: null, error: nodeId ? 'Directory not ready' : 'nodeId required' });
          break;
        }
        const server = this.serverDirectory.getServer(nodeId);
        secureSend(ws, { type: 'servers:detail', server: server || null, error: server ? null : 'Server not found' });
        break;
      }

      default:
        log.debug(`📡 Unknown KOMM message type: ${type}`);
    }
  }

  /**
   * Handle oracle-validated content from peers
   */
  _handleOracleContent(data, origin) {
    const { sealedPackage, attestations } = data;

    // Verify the peer is running valid code
    if (!this.codeProof.isPeerVerified(origin)) {
      log.warn(`⚠️ Received content from unverified peer ${peerTag(origin)}`);
      // Challenge the peer
      const challenge = this.codeProof.generateChallenge(origin);
      this.gossip.spreadRumor('code_proof_challenge', challenge);
      return;
    }

    // Submit to consensus engine
    const result = this.consensus.receivePackage(data);

    if (result.accepted) {
      log.info(`✓ Oracle content accepted: ${result.contentHash?.slice(0, 16)}...`);

      // Record in replication for persistence
      this.replication.recordChange(
        `oracle_${sealedPackage.type}`,
        sealedPackage.contentHash,
        'UPSERT',
        sealedPackage.content
      );
    } else {
      log.warn(`✗ Oracle content rejected: ${result.reason}`);
    }
  }

  /**
   * Handle iO network handshake from peer
   * Verifies network compatibility using fingerprints (no hash exposed)
   */
  _handleNetworkHandshake(data, origin) {
    if (!this.genesisNetwork) return;

    const { handshake, nodeId } = data;
    const verification = this.genesisNetwork.verifyHandshake(handshake);

    // Register the peer
    const compatible = this.genesisNetwork.registerPeer(nodeId || origin, handshake);

    if (compatible) {
      log.debug(`🌐 Peer ${peerTag(origin)} verified on same network: ${handshake.name}`);
    } else {
      log.debug(`⚠️ Peer ${peerTag(origin)} on different network: ${handshake.name} (${handshake.shortId})`);
      log.debug(`   Our network: ${this.genesisNetwork.networkName} (${this.genesisNetwork.networkId})`);
    }

    // Optionally broadcast our handshake back
    if (compatible && !data.isResponse) {
      this.gossip.spreadRumor('network_handshake', {
        handshake: this.genesisNetwork.createHandshake(),
        nodeId: this.identity.identity.nodeId,
        isResponse: true,
      });
    }
  }

  /**
   * Resolve a peer's ML-DSA-65 public key from mesh registries.
   * Mirrors the annex._getPeerPublicKey() pattern:
   *   1. WS peers (direct connections)
   *   2. Relay peer keys (signed relay registration)
   *   3. SHERPA registry (discovered peers)
   * 
   * Returns hex public key string or null if unknown peer.
   */
  _resolvePeerPublicKey(nodeId) {
    // 1. Direct WS peer (most trusted — active connection with verified HELLO)
    if (this.mesh?.peers) {
      const peer = this.mesh.peers.get(nodeId);
      if (peer?.identity?.publicKey) return peer.identity.publicKey;
    }
    // 2. Relay registration keys (signed during relay handshake)
    if (this.mesh?._relayPeerKeys) {
      const key = this.mesh._relayPeerKeys.get(nodeId);
      if (key) return key;
    }
    // 3. SHERPA discovery registry (populated during beacon exchange)
    if (this.mesh?.sherpa?.registry) {
      const regPeer = this.mesh.sherpa.registry.get(nodeId);
      if (regPeer?.publicKey) return regPeer.publicKey;
    }
    return null;
  }

  async _startHttpServer() {
    const app = express();
    this.app = app;  // Store for PeerQuanta endpoints

    // Enable strict routing: /docs and /docs/ are different routes
    app.set('strict routing', true);

    // SECURITY: Do NOT set 'trust proxy'. This is a P2P mesh node, not
    // behind a reverse proxy. Setting trust proxy lets remote attackers
    // forge req.ip via X-Forwarded-For headers. Rate limiting uses
    // validate: { xForwardedForHeader: false } to avoid this class of attack.
    // If deployed behind a known proxy, configure trustedProxies explicitly.

    // Job deposits legitimately carry up to ~2.5MB of hex result +
    // spec (audit-bounded) — scoped parser before the global 1mb cap.
    // Loopback+localAdmin anyway, so the wider limit stays internal.
    app.use('/api/jobs/deposit', express.json({ limit: '4mb' }));
    app.use(express.json({ limit: '1mb' }));  // Limit payload size

    // =========================================
    // SECURITY: Rate Limiting (DoS Protection)
    // =========================================

    // Skip rate limiting for localhost — dashboard, yakapp, and CLI all hit the
    // local node heavily; throttling them degrades the user experience.
    // Remote IPs still get full rate limiting.
    const isLoopback = (req) => {
      // SECURITY: Use raw socket address only — req.ip trusts X-Forwarded-For
      const ip = req.socket?.remoteAddress || '';
      return ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1';
    };

    // Stronger gate for mutating/admin routes: loopback socket AND a Host
    // pinned to loopback. A DNS-rebinding drive-by page resolves to
    // 127.0.0.1 but carries the attacker's hostname in Host — refusing
    // non-loopback Host closes that hole without a token scheme.
    const localAdmin = (req, res, next) => {
      if (!isLoopback(req)) return res.status(403).json({ error: 'loopback only' });
      const h = String(req.headers.host || '')
        .replace(/:\d+$/, '').replace(/^\[|\]$/g, '').toLowerCase();
      if (h !== '127.0.0.1' && h !== 'localhost' && h !== '::1')
        return res.status(403).json({ error: 'admin routes require loopback Host' });
      next();
    };

    // General rate limit: 100 requests per minute per IP (remote only)
    const generalLimiter = rateLimit({
      windowMs: 60 * 1000,  // 1 minute
      max: 100,
      skip: isLoopback,
      message: { error: 'Too many requests, please try again later' },
      standardHeaders: true,
      legacyHeaders: false,
      validate: { xForwardedForHeader: false },
    });

    // Strict rate limit for write operations: 20 per minute (remote only)
    const writeLimiter = rateLimit({
      windowMs: 60 * 1000,
      max: 20,
      skip: isLoopback,
      message: { error: 'Too many write requests, please slow down' },
      standardHeaders: true,
      legacyHeaders: false,
      validate: { xForwardedForHeader: false },
    });

    this._writeLimiter = writeLimiter;

    // Apply general limiter to all routes
    app.use(generalLimiter);

    // CORS — restricted to localhost and configured origins
    const httpPort = this.boundHttpPort || this.config.network.httpPort;
    const allowedOrigins = new Set([
      `http://localhost:${httpPort}`,
      'http://localhost:3090',
      `http://127.0.0.1:${httpPort}`,
      'http://127.0.0.1:3090',
      ...(this.config.cors?.allowedOrigins || []),
    ]);

    app.use((req, res, next) => {
      const origin = req.headers.origin;
      if (origin && allowedOrigins.has(origin)) {
        res.header('Access-Control-Allow-Origin', origin);
      }
      res.header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
      res.header('Access-Control-Allow-Headers', 'Content-Type, Authorization');
      res.header('Vary', 'Origin');
      if (req.method === 'OPTIONS') return res.sendStatus(200);
      next();
    });

    // =========================================
    // SECURITY: Peer authentication middleware
    // =========================================
    // Validates that write requests from peers include a valid ML-DSA-65 signature.
    // Uses real socket address — NOT req.ip — to prevent X-Forwarded-For spoofing.
    // Public key resolved from mesh peer registry, not from nodeId string.
    const requirePeerAuth = (req, res, next) => {
      const nodeId = req.headers['x-node-id'];
      const sig = req.headers['x-node-signature'];
      const ts = req.headers['x-node-timestamp'];

      // Use the RAW socket address, immune to X-Forwarded-For spoofing.
      // req.ip respects 'trust proxy' and can be forged — never use it for auth.
      const rawIP = req.socket?.remoteAddress;
      const isLocal = rawIP === '127.0.0.1' || rawIP === '::1' || rawIP === '::ffff:127.0.0.1';
      if (isLocal) {
        return next();
      }

      // Require node identity headers for remote requests
      if (!nodeId || !sig || !ts) {
        return res.status(401).json({ error: 'Missing peer authentication headers' });
      }

      // Reject stale timestamps — tightened from 30s to 10s
      // With TRIBHUJ ratchet and SSE push, nodes maintain tighter time sync.
      // 10s allows for reasonable network latency while preventing replay attacks.
      const MAX_AUTH_DRIFT_MS = 10000;
      const drift = Math.abs(aguwa.now() - parseInt(ts, 10));
      if (isNaN(drift) || drift > MAX_AUTH_DRIFT_MS) {
        return res.status(401).json({ error: 'Request timestamp too old or invalid' });
      }

      // Resolve the ACTUAL public key for this nodeId from mesh peer registry.
      // The annex._getPeerPublicKey pattern: peers → _relayPeerKeys → sherpa.registry
      const peerPublicKey = this._resolvePeerPublicKey(nodeId);
      if (!peerPublicKey) {
        return res.status(403).json({ error: 'Unknown peer — no public key on record' });
      }

      // Verify ML-DSA-65 signature over (nodeId + timestamp + body hash)
      try {
        const bodyStr = JSON.stringify(req.body || {});
        const payload = `${nodeId}:${ts}:${bodyStr}`;
        const verified = this.identity.verify(payload, sig, peerPublicKey);
        if (!verified) {
          return res.status(403).json({ error: 'Invalid peer signature' });
        }
        req.authenticatedPeer = nodeId;
        req.authenticatedPeerKey = peerPublicKey;
        next();
      } catch (e) {
        return res.status(403).json({ error: 'Signature verification failed' });
      }
    };

    // =========================================
    // SECURITY: Input Validation Helpers
    // =========================================

    const validateUrl = (url) => {
      if (!url || typeof url !== 'string') return false;
      try {
        const parsed = new URL(url);
        return ['ws:', 'wss:', 'http:', 'https:'].includes(parsed.protocol);
      } catch { return false; }
    };

    const validateString = (str, maxLen = 1000) => {
      return str && typeof str === 'string' && str.length <= maxLen;
    };

    const validateObject = (obj) => {
      return obj && typeof obj === 'object' && !Array.isArray(obj);
    };

    // =========================================
    // UNIFIED PUBLIC WEB ROOT
    // =========================================
    // Single static mount for all public assets:
    //   public/dashboard/  — web dashboard UI
    //   public/assets/     — logos and brand assets
    //   public/c2c/assets/ — C2C game art (build artifact)
    //   public/yakai/      — YakAI portraits (build artifact)
    // Build with: npm run build:public
    const publicDir = join(import.meta.dirname, '..', 'public');
    if (existsSync(publicDir)) {
      app.use(express.static(publicDir, {
        maxAge: '7d',
        etag: true,
        fallthrough: true,
        index: false,           // Don't auto-serve index.html at /
        redirect: false,        // Don't redirect /dashboard → /dashboard/
      }));
    }

    // =========================================
    // PUBLIC CONTENT API (No Auth for reads)
    // =========================================

    // Mount content API at /content
    const contentAPI = createContentAPI(this.contentStore, {
      writeLimiter,
      readLimiter: generalLimiter,
      validateString,
      requirePeerAuth,
    });
    app.use('/content', contentAPI);

    // =========================================
    // KOMM STACK API (KATHA/VANI/YURT/GUMBA)
    // Backend for yakapp (GUI) and terminal (CLI) clients
    // =========================================

    if (this.kathaHub) {
      const kommRouter = createKommAPI({
        kathaHub: this.kathaHub,
        vaniHub: this.vaniHub,
        yurtHub: this.yurtHub,
        gumbaHub: this.gumbaHub,
        gossip: this.gossip,
        identity: this.identity,
        mesh: this.mesh,
        writeLimiter,
        requirePeerAuth,
      });
      app.use('/komm', kommRouter);
      log.info('📡 KOMM API mounted at /komm');
    }

    // =========================================
    // DARSHAN Content Streaming API
    // View-don't-copy content delivery
    // =========================================

    if (this.darshanGateway) {
      const darshanRouter = createDarshanAPI({
        darshanGateway: this.darshanGateway,
        gossip: this.gossip,
        identity: this.identity,
        writeLimiter,
        requirePeerAuth,
      });
      app.use('/darshan', darshanRouter);
      log.info('📡 DARSHAN API mounted at /darshan');
    }

    // =========================================
    // PROFILE — Unified Mesh Profiles
    // =========================================

    const profileRouter = createProfileAPI({
      replication: this.replication,
      gossip: this.gossip,
      identity: this.identity,
      writeLimiter,
    });
    app.use('/profile', profileRouter);
    log.info('📡 Profile API mounted at /profile');

    // =========================================
    // TME — Temporal Mesh Encoding
    // =========================================

    if (this.tmeRouter) {
      app.use('/tme', this.tmeRouter);
      log.info('📡 TME API mounted at /tme');
    }

    // =========================================
    // NAKPAK Status Endpoint
    // =========================================

    if (this.nakpakRouter) {
      app.get('/nakpak/status', (req, res) => {
        const circuits = this.nakpakRouter.circuits || new Map();
        const relays = this.nakpakRouter.relays || new Map();
        res.json({
          active: true,
          circuits: circuits.size,
          relays: relays.size,
          nodeId: peerTag(this.identity.identity.nodeId),
        });
      });
    }

    // =========================================
    // SAKSHI Witness + KARMA Status Endpoint
    // =========================================

    if (this.sakshiWitness) {
      app.get('/sakshi/status', (req, res) => {
        const velocityStats = this.velocityMonitor?.getStats?.() || {};
        const karmaStats = this.karmaModel?.getStats?.() || {};

        res.json({
          active: true,
          witness: this.sakshiWitness.toJSON(),
          velocity: {
            active: !!this.velocityMonitor,
            ...velocityStats,
            activeAlerts: this.velocityMonitor?.getActiveAlerts?.() || [],
          },
          karma: {
            active: !!this.karmaModel,
            ...karmaStats,
          },
        });
      });
    }

    // =========================================
    // ANNEX + JHILKE Status Endpoint
    // =========================================

    app.get('/annex/status', (req, res) => {
      const annex = this.mesh?.annex;
      const jhilke = this.mesh?.jhilke;

      if (!annex) {
        return res.json({ active: false, reason: 'ANNEX not initialized' });
      }

      const sessions = annex.listAnnexes().map(s => ({
        ...s,
        nodeId: peerTag(s.nodeId),
      }));

      const jhilkeStats = jhilke?.getStats() || null;

      res.json({
        active: true,
        nodeId: peerTag(this.identity.identity.nodeId),
        stats: annex.getStats(),
        sessions,
        jhilke: jhilkeStats ? {
          ...jhilkeStats,
          coordinatorActive: true,
        } : { coordinatorActive: false },
      });
    });

    // =========================================
    // Ternary Harmonization Status Endpoint
    // =========================================

    app.get('/ternary/status', (req, res) => {
      res.json({
        active: true,
        address162t: this.tritAddress?.toString() || null,
        routing: this.ternaryRouter?.getStatus() || null,
        batchChecksum: batchChecksumVerifier.telemetry,
        ternaryInference: !!this.ternaryInference,
      });
    });

    // =========================================
    // Embedded Documentation (hardcoded, hash-verified)
    // Accessible via yak://docs or http://localhost:PORT/docs/
    // =========================================

    app.get('/docs', (req, res) => {
      res.redirect('/docs/');
    });

    app.get('/docs/', (req, res) => {
      serveDocsFile('index.html', res);
    });

    app.get('/docs/_bundle', (req, res) => {
      try {
        const info = getBundleInfo();
        res.json(info);
      } catch (err) {
        res.status(500).json({ error: 'Bundle info unavailable' });
      }
    });

    app.get('/docs/:file(*)', (req, res) => {
      const file = req.params.file || 'index.html';
      serveDocsFile(file, res);
    });

    // Serve dashboard — single canonical copy at public/dashboard/index.html
    app.get('/dashboard', (req, res) => {
      res.sendFile('dashboard/index.html', { root: join(import.meta.dirname, '..', 'public') });
    });

    // YAKAUTH — the pid ping. A site that issued YakMesh-Challenge calls
    // here to attest: { nonce, host, session } → signed pid attestation.
    // The nonce must have been observed flowing through this node's gate
    // within 60s — binds attestation to real browsing, so remote parties
    // cannot ping the node to harvest the pid for arbitrary challenges.
    app.post('/api/yakauth/attest', writeLimiter, async (req, res) => {
      try {
        const { nonce, host, session } = req.body || {};
        if (!nonce || !host || !session)
          return res.status(400).json({ error: 'nonce, host, session required' });
        if (!this.gate || !this.gate.consumeChallenge(String(nonce), String(host)))
          return res.status(403).json({ error: 'no pending challenge for that nonce' });
        const ts = Math.floor(Date.now() / 1000);
        const message = `yakauth|${this.gate.persistentId()}|${host}|${nonce}|${session}|${ts}`;
        const sig = await this.gate.pqSign(message);
        res.json({
          pid: this.gate.persistentId(),
          nodeId: this.identity?.identity?.nodeId || null,
          ts,
          signature: sig.signature,
          keyId: sig.key_id,
          algorithm: sig.algorithm || 'ML-DSA-65',
        });
      } catch (e) {
        res.status(502).json({ error: `attest failed: ${e.message}` });
      }
    });

    // Health check
    app.get('/health', (req, res) => {
      const wsPeers = this.mesh.getPeers();
      const relayPollCount = this._relayPollers?.size || 0;
      const relayClientCount = this._relayClients?.size || 0;
      const relayOutboxSize = this._relayOutbox
        ? [...this._relayOutbox.values()].reduce((sum, q) => sum + q.length, 0)
        : 0;

      res.json({
        status: 'ok',
        nodeId: this.identity.identity.nodeId,
        persistentId: this.identity.getPersistentId(),  // 162T identity across code upgrades
        peers: wsPeers.length,
        relayPeers: relayPollCount + relayClientCount,
        relayPollers: relayPollCount,
        relayClients: relayClientCount,
        relayOutbox: relayOutboxSize,
        totalPeers: wsPeers.length + relayPollCount + relayClientCount,
        algorithm: 'ML-DSA-65',
        network: this.genesisNetwork ? {
          name: this.genesisNetwork.networkName,
          id: this.genesisNetwork.networkId,
        } : null,
        sherpa: this.sherpa ? {
          registry: this.sherpa.registry?.size() || 0,
          candidates: this.sherpa.getConnectionCandidates(10).length,
        } : null,
        accel: accel.getStatus(),
        prahari: prahari.getStatus(),
        commitReveal: this.commitReveal ? this.commitReveal.getStats() : null,
        timeSource: this.timeSource ? this.timeSource.getStatus() : null,
        aguwa: {
          health: aguwa.health(),
          orderParameter: +aguwa.orderParameter().toFixed(4),
          peerCount: aguwa.peers.size,
          correctionMs: aguwa._correctionMs,
          divergentPeers: aguwa.detectDivergentPeers().length,
        },
        yaktun: this.yakTun ? {
          active: !!this.yakTun.active,
          reason: this.yakTun.active ? null : (this.yakTun.disabledReason || null),
          vIp: this.yakTun.virtualIp || null,
          vIp6: this.yakTun.virtualIpv6 || null,
          underlay: this.yakTun.underlayStatus ? this.yakTun.underlayStatus() : null,
          peers: wsPeers.map(p => ({ nodeId: p.nodeId.slice(0, 20), via: p.via, lifeline: p.lifeline })),
        } : null,
        security: this.mesh.getSecurityStats(),
        khata: this.khataTrust ? {
          ...this.khataTrust.getStats(),
          revocation: this.meshRevocation?.getStats() || null,
          selfImpersonationDetected: this._selfImpersonationCount || 0,
          enforcement: 'accumulate-only',
        } : null,
        domainConsensus: this.domainConsensus ? {
          ...this.domainConsensus.stats,
          activeClaims: this.domainConsensus.activeRequests.size,
          eligibleVerifiers: this.domainConsensus.eligibility.nodeFirstSeen.size,
          enforcement: 'observe-only',
        } : null,
      });
    });

    // Node info
    app.get('/node', (req, res) => {
      res.json({
        ...this.identity.getPublicIdentity(),
        // Keystore-bound canonical claim id — producers need it to
        // compute identity-bound results (expectedResult(claimerId)).
        canonicalNodeId: this._canonicalNodeId || null,
      });
    });

    // Peers list — includes SAMUHA admission verdict + priority + connect time
    app.get('/peers', (req, res) => {
      res.json(this.mesh.getPeers());
    });
    app.get('/api/peers', (req, res) => {
      res.json(this.mesh.getPeers());
    });

    // C2C Lighthouse server directory — the gossip-verified list of game
    // servers on the mesh. Each entry carries the derived YAK-TUN virtual IP
    // (sha3-256(nodeId) → 10.199.b0.b1, same function as mesh/tun.js) so any
    // local client (chautari, yakbrowse) can resolve a server to a routable
    // tunnel address without implementing the derivation itself.
    app.get('/api/servers', (req, res) => {
      const status = req.query.status || null;
      const limit = parseInt(req.query.limit || '100', 10);
      const directory = this.serverDirectory
        ? this.serverDirectory.getDirectory({ status, limit })
        : { servers: [] };
      let raw = directory.servers || directory || [];
      // Merge the mesh-distributed registry — temporal servers.json entries
      // carried by mbox:directory gossip / forwarder cache. chautari, c2c,
      // pondera and friends consume THIS endpoint, so wiring the registry in
      // here gives every local client the anonymous-read directory without
      // a single direct host fetch. Entries are signed beacons — consumers
      // verify, dupes drop by nodeId, heartbeat entries win on fresher data.
      if (this._dirCache?.body?.servers && Date.now() - this._dirCache.ts < 180_000) {
        const seen = new Set(raw.map(s => s.nodeId));
        for (const e of this._dirCache.body.servers) {
          if (e?.nodeId && !seen.has(e.nodeId)) {
            raw = [...raw, { ...e, source: 'registry' }];
            seen.add(e.nodeId);
          }
        }
      }
      const servers = raw.map((s) => {
        const h = crypto.createHash('sha3-256').update(String(s.nodeId)).digest();
        const tunnelIp = `10.199.${h[0]}.${h[1]}`;
        return {
          ...s,
          tunnelIp,
          url: s.c2cPort ? `http://${tunnelIp}:${s.c2cPort}` : null,
        };
      });
      res.json({ servers, total: servers.length, stats: this.serverDirectory?.getStats() || null, serverTime: Date.now() });
    });

    // SAMUHA admission-control status — utilization, verdict tallies,
    // live HOLD queue depth/waiters
    app.get('/api/samuha', (req, res) => {
      const presence = {};
      for (const [nodeId, entry] of (this._presenceBook || [])) {
        presence[nodeId.slice(-8)] = entry;
      }
      res.json({ ...this.mesh.getSamuhaStatus(), stupaPresence: presence });
    });

    // AGUWA Kuramoto status — canonical /api surface (same payload as /time/aguwa)
    app.get('/api/aguwa', (req, res) => {
      const status = aguwa.getStatus();
      const divergent = aguwa.detectDivergentPeers();
      res.json({ ...status, divergentPeers: divergent });
    });

    // SEVA: local work-request trigger + capability view (localhost only —
    // firing a mesh job is a privileged local action)
    app.get('/api/seva', (req, res) => {
      if (!this.seva) return res.status(503).json({ error: 'SEVA not initialized' });
      const peers = {};
      for (const [peerId, cap] of this.seva.peerCapabilities) {
        peers[peerId] = { slots: [...cap.slots], accelerated: cap.accelerated, lastSeen: cap.lastSeen };
      }
      res.json({
        enabled: this.seva.enabled,
        servedSlots: this.seva.availableSlots ? [...this.seva.availableSlots] : 'all',
        activeJobs: this.seva.activeJobs,
        totalServed: this.seva.totalServed,
        peerCapabilities: peers,
      });
    });

    app.post('/api/seva/request', async (req, res) => {
      if (!this.seva) return res.status(503).json({ error: 'SEVA not initialized' });
      const { slot, params } = req.body || {};
      try {
        const result = await this.seva.requestWork(slot, params || {});
        res.json(result);
      } catch (err) {
        res.status(400).json({ error: err.message });
      }
    });

    // ── Update propagation (ACT announce layer) — loopback only ──────
    // These endpoints decide whether this machine joins a proposed
    // network. Loopback-only: the operator is the authority.

    app.get('/api/update', async (req, res) => {
      // Surface a manually-staged package (dashboard upload) alongside
      // mesh-announced offers — the dashboard needs one status view.
      let stagedPackage = null;
      try {
        const stagedZip = join(import.meta.dirname, '..', 'data', 'pending-update', 'package.zip');
        if (existsSync(stagedZip)) {
          const offerPath = join(import.meta.dirname, '..', 'data', 'pending-update', 'offer.json');
          const offer = existsSync(offerPath) ? JSON.parse(readFileSync(offerPath, 'utf8')) : {};
          stagedPackage = {
            packageHash: offer.packageHash || crypto.createHash('sha3-256').update(readFileSync(stagedZip)).digest('hex'),
            size: statSync(stagedZip).size,
            source: offer.source || 'unknown',
            stagedAt: offer.stagedAt || null,
          };
        }
      } catch { }
      let version = null;
      try {
        version = JSON.parse(readFileSync(join(import.meta.dirname, '..', 'package.json'), 'utf8')).version;
      } catch { }
      res.json({
        driftDetected: !!this._actDriftDetected,
        version,
        pendingOffer: this._pendingUpgradeOffer || null,
        accepted: !!this._acceptedUpgrade,
        pendingACT: this._pendingACTProposal || null,
        stagedPackage,
        supervised: process.env.YAKMESH_SUPERVISED === '1',
        trustedAnnouncers: this.config.updates?.trustedAnnouncers || [],
        // Witnessed peer landings — signed same-files proof objects,
        // journaled verbatim in data/upgrade-witnesses.jsonl.
        landedPeers: this._landedPeers
          ? [...this._landedPeers.values()].map(p => ({
            peer: p.persistentId || p.origin,
            network: p.networkName, generation: p.generation,
            direction: p.direction, epoch: p.epoch,
          }))
          : [],
        // Honest bridge report — offer signature verification, hourglass
        // signing, and hardware proofs all depend on this being true.
        pqBridge: {
          available: await avothBridge.isAvailable(),
          url: process.env.YAKOS_PQ_BRIDGE || 'http://127.0.0.1:9995',
          managed: !!process.env.YAKMESH_SUPERVISED, // supervisor owns spawn/adopt
        },
      });
    });

    // Announce a new network — landmark role. Signs the proposal with
    // the Hourglass OTS when the pq-bridge is up (unsigned announcements
    // are gossiped flagged; receivers weight them accordingly).
    // STUPA broadcast origination — the beacon's operator surface. Payload is
    // control-plane JSON; bulk material rides TME and broadcasts CARRY THE
    // ANNOUNCEMENT (hash+ref), never the mass. Loopback-only like all admin.
    app.post('/api/stupa/broadcast', localAdmin, async (req, res) => {
      if (!isLoopback(req)) return res.status(403).json({ error: 'loopback only' });
      if (!this.mesh?.stupa) return res.status(503).json({ error: 'stupa not wired' });
      const { payload, priority, ttl, confirmDelivery } = req.body || {};
      if (!payload || typeof payload !== 'object') {
        return res.status(400).json({ error: 'payload object required' });
      }
      const result = this.mesh.stupa.broadcast(payload, {
        priority: typeof priority === 'number' ? priority : 0,
        ...(ttl ? { ttl } : {}),
        confirmDelivery: !!confirmDelivery,
        onDeliveryConfirm: confirmDelivery ? (r) => {
          log.info('STUPA delivery confirmed', {
            id: r.messageId?.slice(0, 12), received: r.receivedCount, expected: r.expectedCount,
          });
        } : undefined,
      });
      res.json({ ok: true, ...result, peers: this.mesh.stupa.peers.size });
    });

    app.post('/api/update/announce', localAdmin, async (req, res) => {
      if (!isLoopback(req)) return res.status(403).json({ error: 'loopback only' });
      const { newCodeHash, changelog, sourceUrl, effectiveTime, packagePath, actDelaySeconds, actInEpochs } = req.body || {};
      if (!newCodeHash || !changelog) {
        return res.status(400).json({ error: 'newCodeHash and changelog required' });
      }
      const proposal = {
        newCodeHash, changelog,
        sourceUrl: sourceUrl || null,
        effectiveTime: effectiveTime || Date.now() + 7 * 24 * 60 * 60 * 1000,
        epoch: avothBridge.currentEpoch(),
        announcer: this.identity.identity.nodeId,
        announcerPersistentId: this.identity.getPersistentId?.() || null,
      };
      // Stage the package bytes so peers can fetch them after opting in.
      // The sha3-256+size go inside the signed proposal — fetch is verified
      // end-to-end against what was announced.
      if (packagePath) {
        try {
          const staged = await this.updateTransfer.stagePackage(packagePath);
          proposal.packageHash = staged.packageHash;
          proposal.packageSize = staged.packageSize;
        } catch (err) {
          return res.status(400).json({ error: `package staging failed: ${err.message}` });
        }
      }
      if (await avothBridge.isAvailable()) {
        const sig = await avothBridge
          .hourglassSign(this._canonicalUpgradeProposal(proposal))
          .catch(() => null);
        proposal.signature = sig?.signature ?? null;
        // The signer's full epoch commitment set — a foreign hourglass
        // can't be verified without it (each node's glass is uniquely
        // seeded). It rides the rumor, which is ML-DSA-signed, so the
        // set is bound to the announcer's identity.
        proposal.sigCommitments = sig?.commitments ?? null;
      }
      this.gossip.spreadRumor('upgrade:proposal', proposal);
      // Re-announce machinery (round-29 gap): the offer used to be a
      // single-emission rumor — one jittered send and the round was
      // invisible to a peer forever. While the round lives, re-gossip on a
      // chirp-aligned cadence; dedup makes repetition cheap for peers that
      // already hold it. Self-terminating: the interval clears itself when
      // the consent window passes or the round state evaporates.
      this._announcedOffer = proposal;
      if (this._offerRegossipTimer) clearInterval(this._offerRegossipTimer);
      this._offerRegossipTimer = setInterval(() => {
        const closeMs = this._pendingACTProposal?.consentCloseMs ?? null;
        const roundLive = closeMs ? Date.now() < closeMs
          : !!(this._pendingACTProposal || this._acceptedUpgrade);
        if (!roundLive || !this._announcedOffer) {
          clearInterval(this._offerRegossipTimer);
          this._offerRegossipTimer = null;
          return;
        }
        this.gossip.spreadRumor('upgrade:proposal', this._announcedOffer);
      }, 90000);
      this._offerRegossipTimer.unref?.();
      log.warn('UPDATE: announcement gossiped', {
        newNetwork: newCodeHash.slice(0, 16),
        signed: !!proposal.signature,
      });

      // The announcer is the ACT coordinator — it must propose the
      // transition epoch while still on the shared network (a post-swap
      // node is fingerprint-gated away from un-upgraded peers).
      // Announcing a package is the operator's explicit act = our own
      // consent: stage our copy and schedule the ACT proposal.
      if (proposal.packageHash) {
        this._acceptedUpgrade = {
          ...proposal, announcer: this.identity.identity.nodeId,
          announcerPersistentId: proposal.announcerPersistentId,
          announcerPinned: true, acceptedAt: Date.now(),
        };
        this._fetchAcceptedPackage().catch(err =>
          log.error('UPDATE: coordinator self-stage failed', { error: err.message }));
        const delaySec = Number.isFinite(actDelaySeconds) ? actDelaySeconds : 60;
        const epochsAhead = Number.isFinite(actInEpochs) ? actInEpochs : null;
        setTimeout(() => this._initiateACTProposal(epochsAhead), delaySec * 1000);
        log.warn('UPDATE: ACT coordination armed', {
          proposeInSec: delaySec, epochsAhead: epochsAhead ?? 'aguwa-auto',
        });
      }
      res.json({ announced: true, signed: !!proposal.signature, proposal });
    });

    // Operator opt-in — the human decision. Marks the offer accepted;
    // when the ACT epoch proposal arrives it is consented automatically
    // (the offer is the "what", the ACT proposal is the "when").
    app.post('/api/update/accept', localAdmin, async (req, res) => {
      if (!isLoopback(req)) return res.status(403).json({ error: 'loopback only' });
      if (!this._pendingUpgradeOffer) {
        return res.status(404).json({ error: 'no pending offer' });
      }
      // Round-bound consent: the POST must carry the pending offer's own key —
      // anything else is a stale note, a blind script, or a confused operator,
      // and the refusal is loud rather than the consent silent.
      const pendingKey = this._pendingUpgradeOffer.packageHash
        || this._pendingUpgradeOffer.newCodeHash || this._pendingUpgradeOffer.changelog;
      if (!req.body?.offerKey || req.body.offerKey !== pendingKey) {
        log.warn('UPDATE: acceptance REFUSED — key does not bind the pending offer', {
          got: String(req.body?.offerKey || 'none').slice(0, 16),
        });
        return res.status(409).json({ error: 'offerKey missing or does not match the pending offer' });
      }
      this._acceptedUpgrade = { ...this._pendingUpgradeOffer, acceptedAt: Date.now() };
      // Acceptance is terminal, exactly like rejection: the offer is consumed
      // and re-gossiped duplicates never re-surface or re-consent (round-32:
      // a second acceptance logged 5 minutes after the first because the
      // offer re-armed under the operator's later click).
      (this._acceptedOffers ??= new Set()).add(pendingKey);
      this._pendingUpgradeOffer = null;
      log.warn('UPDATE: operator accepted offer', {
        announcer: peerTag(this._acceptedUpgrade.announcer),
      });
      // The consent state is resolved — the toast leaves the screen. The
      // note persists in the bay's history; without this signal the
      // surface looked dead even though every click was firing.
      yakosNotes.resolveUpgradeOfferNote(this._pendingUpgradeOffer).catch(() => { });
      // If an ACT proposal is already pending, consent now.
      if (this._pendingACTProposal) {
        this._consentACT(this._pendingACTProposal.targetEpoch, 'accept');
      }
      // Pull the package bytes from the announcer (verified end-to-end
      // against the signed packageHash) — staged for restart-time swap.
      this._fetchAcceptedPackage().catch(err =>
        log.error('UPDATE: package fetch failed', { error: err.message }));
      res.json({ accepted: true, fetching: !!this._acceptedUpgrade.packageHash });
    });

    // Ternary consent — the JHILKE grammar at the operator surface.
    // abstain: the epistemic middle. The offer STAYS pending (the notes
    // bay keeps working action buttons; consent given hours late is
    // still consent), the abstain vote gossips as witness — "alive, saw
    // it, undecided" is diagnostically distinct from a dead node — and
    // the one-shot latch is NOT consumed. Re-offer pressure is the
    // epoch countdown itself plus the persistent note.
    app.post('/api/update/abstain', localAdmin, async (req, res) => {
      if (!isLoopback(req)) return res.status(403).json({ error: 'loopback only' });
      if (!this._pendingUpgradeOffer) {
        return res.status(404).json({ error: 'no pending offer' });
      }
      this._abstainedUpgrade = { ...this._pendingUpgradeOffer, abstainedAt: Date.now() };
      if (this._pendingACTProposal) {
        this._consentACT(this._pendingACTProposal.targetEpoch, 'abstain');
      }
      // Abstain answers the knock — the toast resolves even though the
      // offer itself stays open. The bay's buttons remain the late-
      // consent path; the screen does not hold an answered question.
      yakosNotes.resolveUpgradeOfferNote(this._pendingUpgradeOffer).catch(() => { });
      log.info('UPDATE: operator abstained — offer remains open', {
        announcer: peerTag(this._pendingUpgradeOffer.announcer),
      });
      res.json({ abstained: true, offerOpen: true });
    });

    // reject: terminal refusal — the window closes for this offer. The
    // reject vote gossips (witness, not consensus); the rejection is
    // remembered in-memory so a re-gossiped duplicate does not re-prompt
    // within this process lifetime. /api/update/decline remains as the
    // legacy alias — same terminal semantics it always had.
    const rejectHandler = async (req, res) => {
      if (!isLoopback(req)) return res.status(403).json({ error: 'loopback only' });
      const had = !!this._pendingUpgradeOffer;
      const key = this._pendingUpgradeOffer?.packageHash
        || this._pendingUpgradeOffer?.newCodeHash || null;
      if (key) {
        if (!this._rejectedOffers) this._rejectedOffers = new Set();
        this._rejectedOffers.add(key);
      }
      // Terminal refusal resolves the surface state along with the offer.
      yakosNotes.resolveUpgradeOfferNote(this._pendingUpgradeOffer).catch(() => { });
      this._pendingUpgradeOffer = null;
      this._acceptedUpgrade = null;
      this._abstainedUpgrade = null;
      if (this._pendingACTProposal) {
        this._consentACT(this._pendingACTProposal.targetEpoch, 'reject');
      }
      res.json({ rejected: had });
    };
    app.post('/api/update/reject', localAdmin, rejectHandler);
    app.post('/api/update/decline', localAdmin, rejectHandler);

    // ── Manual upgrade — stage a downloaded package from the dashboard ──
    // Accepts raw bytes: .zip (ACT package) staged directly, or .tgz
    // (npm tarball) normalized into the same package.zip format.
    // data/, node_modules/, models/, .git/ are never touched by the swap —
    // identity and personal setup ride through.
    app.post('/api/update/stage',
      localAdmin, express.raw({ type: () => true, limit: '64mb' }),
      async (req, res) => {
        if (!isLoopback(req)) return res.status(403).json({ error: 'loopback only' });
        const body = req.body;
        if (!Buffer.isBuffer(body) || !body.length) {
          return res.status(400).json({ error: 'raw package bytes required' });
        }
        const pendingDir = join(import.meta.dirname, '..', 'data', 'pending-update');
        try {
          let zipBuf;
          if (body.length >= 2 && body[0] === 0x1f && body[1] === 0x8b) {
            // gzip → treat as .tgz: extract via system tar, normalize to zip
            const extractDir = join(pendingDir, `extract-${Date.now()}`);
            mkdirSync(extractDir, { recursive: true });
            const tmpTgz = join(extractDir, 'pkg.tgz');
            writeFileSync(tmpTgz, body);
            const { execSync } = await import('node:child_process');
            // Validate members BEFORE extract: refuse traversal, absolute
            // paths, and links (a symlink member + later file writes through
            // it — classic tar escape). tar's own guards are a backstop,
            // not the boundary.
            const listing = execSync(`tar -tzf "${tmpTgz}"`,
              { stdio: ['ignore', 'pipe', 'pipe'] }).toString().split('\n').filter(Boolean);
            const types = execSync(`tar -tvzf "${tmpTgz}"`,
              { stdio: ['ignore', 'pipe', 'pipe'] }).toString().split('\n');
            if (types.some(l => /^[lh]/.test(l)))
              throw new Error('tarball contains links — refusing extract');
            if (listing.some(n => n.startsWith('/') || n.split('/').includes('..')))
              throw new Error('tarball member escapes extract dir');
            execSync(`tar -xzf "${tmpTgz}" -C "${extractDir}" --no-same-owner`,
              { stdio: ['ignore', 'pipe', 'pipe'] });
            let base = extractDir;
            if (existsSync(join(base, 'package', 'package.json'))) base = join(base, 'package');
            const entries = [...walkUpgradeFiles(base)]
              .map(({ abs, rel }) => ({ name: rel, data: readFileSync(abs) }));
            if (!entries.length) throw new Error('tarball contained no files');
            zipBuf = zipStore(entries);
            rmSync(extractDir, { recursive: true, force: true });
          } else {
            // Validate it's really a zip with real entries
            zipBuf = body;
            if (![...zipEntries(zipBuf)].length) throw new Error('zip has no entries');
          }
          // Sanity: a yakmesh package carries package.json
          const names = new Set([...zipEntries(zipBuf)].map(e => e.name.replace(/\\/g, '/')));
          if (!names.has('package.json')) {
            return res.status(400).json({ error: 'not a yakmesh package (no package.json)' });
          }
          mkdirSync(pendingDir, { recursive: true });
          writeFileSync(join(pendingDir, 'package.zip'), zipBuf);
          const pkgHash = crypto.createHash('sha3-256').update(zipBuf).digest('hex');
          writeFileSync(join(pendingDir, 'offer.json'), JSON.stringify({
            packageHash: pkgHash,
            size: zipBuf.length,
            source: 'manual-upload',
            stagedAt: new Date().toISOString(),
          }, null, 2));
          log.warn('UPDATE: manual package staged via dashboard', {
            hash: pkgHash.slice(0, 12), size: zipBuf.length, files: names.size,
          });
          res.json({ staged: true, packageHash: pkgHash, size: zipBuf.length, files: names.size });
        } catch (err) {
          res.status(400).json({ error: `stage failed: ${err.message}` });
        }
      });

    // Apply a staged package: write the act-restart marker and exit —
    // the supervisor (yakmesh-run.js) performs the swap on respawn.
    // data/ is preserved by the apply engine; rollback lands in data/.
    app.post('/api/update/apply', localAdmin, async (req, res) => {
      if (!isLoopback(req)) return res.status(403).json({ error: 'loopback only' });
      const stagedZip = join(import.meta.dirname, '..', 'data', 'pending-update', 'package.zip');
      if (!existsSync(stagedZip)) {
        return res.status(404).json({ error: 'no staged package — POST /api/update/stage first' });
      }
      const pkgHash = crypto.createHash('sha3-256').update(readFileSync(stagedZip)).digest('hex');
      const markerPath = join(import.meta.dirname, '..', 'data', 'act-restart.json');
      writeFileSync(markerPath, JSON.stringify({
        actVersion: 1,
        manual: true,
        stagedHash: pkgHash,
        executedAt: new Date().toISOString(),
      }, null, 2));
      res.json({
        applying: true, packageHash: pkgHash,
        note: 'Node stopping — relaunch via yakmesh-run / the supervisor applies the swap.',
      });
      log.warn('UPDATE: manual apply — marker written, exiting for supervisor swap', {
        hash: pkgHash.slice(0, 12),
      });
      setTimeout(async () => {
        await this.stop().catch(() => { });
        process.exit(0);
      }, 500);
    });

    // ── Claim ledger: witnessed contribution claims + epoch attestation ──
    // Read-only view of an epoch's witnessed claims, their verification
    // verdicts, the Merkle claim root, and the k-of-m attestation set.
    app.get('/api/claims/epoch/:epoch', async (req, res) => {
      const epoch = parseInt(req.params.epoch, 10);
      if (!Number.isInteger(epoch)) {
        return res.status(400).json({ error: 'epoch must be an integer' });
      }
      const claims = this.claimLedger?.epochClaims(epoch) || [];
      res.json({
        epoch,
        count: claims.length,
        claims,
        claimRoot: await this.claimLedger?.epochClaimRoot(epoch) || null,
        attestedSet: this.attestationGossip?.attestedSet(epoch) || [],
      });
    });

    // Trigger seal verification + epoch-root attestation for a closed
    // epoch. Mutating — hourglass-signs the claim root via the keystore —
    // so loopback only, same gate as /api/update/accept.
    app.post('/api/claims/epoch/:epoch/attest', localAdmin, async (req, res) => {
      if (!isLoopback(req)) return res.status(403).json({ error: 'loopback only' });
      const epoch = parseInt(req.params.epoch, 10);
      if (!Number.isInteger(epoch)) {
        return res.status(400).json({ error: 'epoch must be an integer' });
      }
      try {
        const seals = await this.claimLedger?.verifyEpochSeals(epoch);
        const attestation = await this.claimLedger?.attestEpoch(epoch);
        res.json({ epoch, seals, attestation });
      } catch (err) {
        res.status(500).json({ error: err.message });
      }
    });

    // Producer link — a local producer (c2c, Sonus Libre, FFPL…) asks us
    // to issue a work receipt bound to a worker's claim. Loopback only:
    // issuance signs with THIS node's key — remote issuance would let
    // callers mint attestations for arbitrary work. The receipt binds
    // (workerNode, epoch, seal) — the worker's claim binding. Self-work
    // (workerNode = our canonical id) lands in our own receiptBook.
    app.post('/api/receipts/issue', localAdmin, async (req, res) => {
      if (!isLoopback(req)) return res.status(403).json({ error: 'loopback only' });
      const b = req.body || {};
      // A receipt binds the epoch of the claim that will carry it — and
      // claim payloads are built at that epoch's first heartbeat beat,
      // so a receipt for the CURRENT epoch only lands if it predates the
      // build. Default to the next epoch: the claim that can still
      // carry it. Past epochs are already settled — reject them.
      const curEpoch = Math.floor(Date.now() / 30000);
      const epoch = Number.isInteger(b.epoch) ? b.epoch : curEpoch + 1;
      if (epoch < curEpoch) {
        return res.status(400).json({ error: 'epoch already closed — receipts bind a future claim' });
      }
      if (typeof b.workerNode !== 'string' || !/^[0-9a-f]{64}$/.test(b.workerNode)) {
        return res.status(400).json({ error: 'workerNode must be 64 hex chars' });
      }
      if (!Number.isInteger(b.workClass) || b.workClass < 1 || b.workClass > 5) {
        return res.status(400).json({ error: 'workClass must be 1-5' });
      }
      if (typeof b.resultHash !== 'string' || !/^[0-9a-f]{64}$/.test(b.resultHash)) {
        return res.status(400).json({ error: 'resultHash must be 64 hex chars' });
      }
      // Resolve the worker's claim binding — our own seal from the live
      // claim state (current epoch) or the keystore-derived seal for a
      // future epoch (deterministic — the bridge serves any epoch); a
      // foreign worker's seal comes from what we witnessed, which only
      // exists for the live epoch.
      let seal = null;
      if (b.workerNode === this._canonicalNodeId) {
        if (epoch === curEpoch) {
          const state = await contributionMeshState(Date.now());
          if (state?.epoch === epoch) seal = state.seal;
        } else {
          try {
            const bridge = process.env.YAKOS_PQ_BRIDGE || 'http://127.0.0.1:9995';
            const s = await fetch(`${bridge}/yakcoin/seal?epoch=${epoch}`,
              { signal: AbortSignal.timeout(1500) }).then(r => r.json());
            if (s?.node_id === b.workerNode && Array.isArray(s.seal)) seal = s.seal;
          } catch { /* bridge down — seal unresolvable, 404 below */ }
        }
      } else {
        if (epoch !== curEpoch) {
          return res.status(400).json({ error: 'foreign worker claims only bind in their live epoch' });
        }
        const claim = this.claimLedger?.epochClaims(epoch)
          ?.find(c => c.nodeId === b.workerNode);
        seal = claim?.seal ?? null;
      }
      if (!seal) {
        return res.status(404).json({
          error: 'no witnessed claim for workerNode at epoch — cannot bind receipt',
        });
      }
      const receipt = this.issueReceipt(
        { nodeId: b.workerNode, epoch, seal },
        {
          jobId: /^[0-9a-f]{64}$/.test(b.jobId || '') ? b.jobId
            : accel.bytesToHex(accel.sha3_256(`${b.workerNode}:${epoch}:${b.resultHash}:${Date.now()}`)),
          workClass: b.workClass,
          resultHash: b.resultHash,
          feePaid: Number.isSafeInteger(b.feePaid) && b.feePaid >= 0 ? b.feePaid : 0,
        },
        typeof b.peerId === 'string' ? b.peerId : null,
      );
      if (!receipt) return res.status(500).json({ error: 'receipt signing failed' });
      res.json({ ok: true, epoch, workerNode: b.workerNode, receipt });
    });

    // Producer job deposit — a completed deterministic job queues for
    // the next committing claim (jobRoot = sha3_256 of concatenated
    // results, bound to claimRef nodeId:epoch). Loopback only: deposits
    // go straight into OUR claim's jobRoot, so a remote caller must
    // never inject work we didn't do — that would be self-fraud.
    app.post('/api/jobs/deposit', localAdmin, (req, res) => {
      if (!isLoopback(req)) return res.status(403).json({ error: 'loopback only' });
      const r = this.jobStore.deposit(req.body);
      if (r.error) return res.status(400).json({ error: r.error });
      res.json({ ok: true, jobId: r.jobId, pending: this.jobStore.pending.length });
    });

    // Job pipeline status — pending queue + committed reveals. The
    // claimRef a committed batch answers for is derivable from it.
    app.get('/api/jobs/status', (req, res) => {
      const committed = [];
      for (const [ref, c] of this.jobStore.committed) {
        committed.push({ claimRef: ref, jobRoot: c.jobRoot,
          jobs: c.jobIds?.length ?? 0 });
      }
      res.json({
        pending: this.jobStore.pending.map(j => ({
          jobId: j.jobId, kind: j.spec?.kind,
          resultBytes: j.resultHex.length / 2, wallMs: j.wallMs,
        })),
        committed,
      });
    });

    // =========================================
    // SHERPA: Decentralized Peer Discovery
    // =========================================

    // Beacon endpoint for SHERPA peer discovery
    // This allows other nodes to discover us and our known peers
    if (this.sherpa) {
      app.get('/.well-known/yakmesh/beacon', createBeaconMiddleware(this.sherpa));
    }

    // SHERPA discovery stats
    app.get('/sherpa/status', (req, res) => {
      if (!this.sherpa) {
        return res.status(503).json({ error: 'SHERPA not initialized' });
      }
      res.json(this.sherpa.getStats());
    });

    // Get connection candidates from SHERPA
    app.get('/sherpa/candidates', (req, res) => {
      if (!this.sherpa) {
        return res.status(503).json({ error: 'SHERPA not initialized' });
      }
      res.json(this.sherpa.getConnectionCandidates(10));
    });

    // =========================================
    // ACCEL: Hardware Acceleration Status
    // =========================================
    app.get('/accel', (req, res) => {
      res.json(accel.getStatus());
    });

    app.get('/accel/telemetry', (req, res) => {
      res.json(accel.getTelemetry());
    });

    // =========================================
    // COMPUTE SCHEDULER: Heterogeneous GPU/NPU/CPU
    // =========================================
    app.get('/scheduler', (req, res) => {
      res.json(accel.scheduler.getStatus());
    });

    app.get('/scheduler/training-data', (req, res) => {
      const n = Math.min(parseInt(req.query.n) || 100, 5000);
      res.json(accel.scheduler.getTrainingData(n));
    });

    // =========================================
    // PRAHARI: Mesh-Consensus Entropy Status
    // =========================================
    app.get('/prahari', (req, res) => {
      res.json({
        ...prahari.getStatus(),
        commitReveal: this.commitReveal ? this.commitReveal.getStats() : null,
      });
    });

    // Backward compat: /steadywatch still works
    app.get('/steadywatch', (req, res) => {
      res.json({
        ...prahari.getStatus(),
        commitReveal: this.commitReveal ? this.commitReveal.getStats() : null,
      });
    });

    // Domain-separated entropy seed for external consumers (Pondera Next, etc.)
    app.get('/prahari/seed', (req, res) => {
      const bytes = Math.max(1, Math.min(256, parseInt(req.query.bytes, 10) || 32));
      const rawLabel = String(req.query.label || 'GAME').slice(0, 64);
      const label = rawLabel.replace(/[^a-zA-Z0-9_-]/g, '');
      const domainLabel = 'PRAHARI-' + label;
      const seed = prahari.squeeze(bytes, domainLabel);
      res.json({
        hex: Buffer.from(seed).toString('hex'),
        bytes,
        label,
        absorbCount: prahari.getStatus().absorbCount,
      });
    });

    // =========================================
    // PUBLIC ENTROPY BEACON API (Paranoid Entropy Beacon)
    // Open CORS + generous rate limits for external entropy consumers
    // =========================================
    const publicBeaconLimiter = rateLimit({
      windowMs: 60 * 1000,
      max: 300,
      skip: isLoopback,
      standardHeaders: true,
      legacyHeaders: false,
      message: { error: 'Rate limit exceeded. Try again in a minute.' },
    });

    const openCors = (req, res, next) => {
      res.header('Access-Control-Allow-Origin', '*');
      res.header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
      res.header('Access-Control-Allow-Headers', 'Content-Type');
      if (req.method === 'OPTIONS') return res.sendStatus(200);
      next();
    };

    app.get('/public/latest', publicBeaconLimiter, openCors, (req, res) => {
      if (!this.commitReveal) {
        return res.status(503).json({ error: 'Commit-reveal beacon not initialized' });
      }
      const pulse = this.commitReveal.getLatestPulse();
      if (!pulse) {
        return res.status(503).json({ error: 'No pulse available yet. Wait for the first round to complete.' });
      }
      res.json(pulse);
    });

    app.get('/public/:round', publicBeaconLimiter, openCors, (req, res) => {
      if (!this.commitReveal) {
        return res.status(503).json({ error: 'Commit-reveal beacon not initialized' });
      }
      const round = parseInt(req.params.round, 10);
      if (isNaN(round) || round < 1) {
        return res.status(400).json({ error: 'Invalid round number' });
      }
      const pulse = this.commitReveal.getPulse(round);
      if (!pulse) {
        return res.status(404).json({ error: 'Pulse not found for this round' });
      }
      res.json(pulse);
    });

    app.get('/public', publicBeaconLimiter, openCors, (req, res) => {
      if (!this.commitReveal) {
        return res.status(503).json({ error: 'Commit-reveal beacon not initialized' });
      }
      const limit = Math.min(1000, Math.max(1, parseInt(req.query.limit, 10) || 100));
      const offset = Math.max(0, parseInt(req.query.offset, 10) || 0);
      res.json({
        pulses: this.commitReveal.getPulseHistory(limit, offset),
        limit,
        offset,
      });
    });

    app.get('/info', publicBeaconLimiter, openCors, (req, res) => {
      if (!this.commitReveal) {
        return res.status(503).json({ error: 'Commit-reveal beacon not initialized' });
      }
      res.json(this.commitReveal.getGenesisInfo());
    });

    app.post('/public/verify', publicBeaconLimiter, openCors, (req, res) => {
      if (!this.commitReveal || !this.identity) {
        return res.status(503).json({ error: 'Beacon not initialized' });
      }
      const { round, randomness, timestamp, previous_signature, signature, public_key } = req.body;
      if (!signature || !randomness) {
        return res.status(400).json({ error: 'Missing signature or randomness in request body' });
      }
      const payload = JSON.stringify({
        round: round ?? null,
        randomness,
        timestamp: timestamp ?? null,
        previous_signature: previous_signature ?? null,
      });
      const pk = public_key || this.identity.identity.publicKey;
      const valid = this.identity.verify(payload, signature, pk);
      res.json({
        valid,
        round: round ?? null,
        verifiedAgainst: pk.slice(0, 32) + '...',
      });
    });

    // =========================================
    // SHERPA HTTP Relay: Mesh messaging over HTTP
    // =========================================
    // Allows nodes behind firewalls to exchange mesh messages via HTTP POST
    // instead of WebSocket. The PHP bridge on yakmesh.dev proxies to this.
    // Message flow: Remote Node → HTTPS POST yakmesh.dev/mesh/relay → PHP → localhost:<httpPort>/mesh/relay

    // Accept inbound mesh messages via HTTP (signed, verified)
    app.post('/mesh/relay', writeLimiter, (req, res) => {
      // Handle relay registration (action: 'register') through the same endpoint
      // so it works through the PHP bridge which only proxies POST /mesh/relay
      // Sealed handle-routed request (bridgebox + wormhole handle): the PHP
      // mailbox stored only {h, kemPublicKey?, sealed} — open the box and let
      // the inner payload flow through the normal register/batch paths.
      // The handle binding is recorded on register success below.
      if (req.body.sealed && req.body.h) {
        const bridgeIdent = this._loadBridgeIdentity();
        if (!bridgeIdent?.kemSecretKey) {
          return res.status(503).json({ error: 'sealed relay not supported (no bridge identity)' });
        }
        let inner;
        try {
          inner = bridgeOpen(bridgeIdent.kemSecretKey, req.body.sealed);
        } catch {
          return res.status(403).json({ error: 'sealed batch open failed' });
        }
        delete inner._pad;
        if (!inner || typeof inner !== 'object') {
          return res.status(400).json({ error: 'sealed inner payload malformed' });
        }
        inner._h = req.body.h;                 // routing handle for binding
        inner._kemPub = req.body.kemPublicKey; // client's mailbox kem pub
        req.body = inner;
      }

      if (req.body.action === 'register') {
        const { nodeId, networkName, publicKey, capabilities, signature, timestamp } = req.body;
        if (!nodeId || !networkName) {
          return res.status(400).json({ error: 'nodeId and networkName required for register' });
        }

        // 1:1 identity rule — a nodeId is one node. Refuse registrations that
        // claim our own identity, or an identity already holding a live WS
        // peer slot. A cloned key is cryptographically indistinguishable, so
        // channel exclusivity is the enforceable boundary.
        if (nodeId === this.identity.identity.nodeId) {
          log.warn('Relay registration refused — self-impersonation', { ip: req.ip });
          return res.status(403).json({ error: 'Self-registration refused' });
        }
        // Same-codebase = same-network: a registration declaring a different
        // network is not a peer, it's cross-partition chatter. The handshake
        // layer enforces this via fingerprint; the relay must gate it too.
        if (this.genesisNetwork?.networkName && networkName !== this.genesisNetwork.networkName) {
          log.warn('Relay registration refused — network mismatch', {
            peer: peerTag(nodeId), theirs: networkName, ours: this.genesisNetwork.networkName,
          });
          return res.status(403).json({ error: 'Network mismatch' });
        }
        const livePeer = this.mesh?.peers?.get(nodeId);
        if (livePeer?.ws?.readyState === WebSocket.OPEN) {
          log.warn('Relay registration refused — identity already connected via WS', {
            peer: peerTag(nodeId), ip: req.ip,
          });
          return res.status(409).json({ error: 'Identity already connected' });
        }

        // Timestamp is REQUIRED for replay protection — reject if missing or stale
        if (!timestamp || typeof timestamp !== 'number') {
          return res.status(400).json({ error: 'timestamp required for registration (replay protection)' });
        }
        if (Math.abs(aguwa.now() - timestamp) > 300000) {
          return res.status(403).json({ error: 'Registration timestamp too old (replay protection)' });
        }

        // Verify ML-DSA-65 registration signature — no unsigned registrations
        if (!signature || !publicKey) {
          return res.status(403).json({ error: 'Signed registration required (signature + publicKey)' });
        }

        // SECURITY: For FIRST registration, we must trust the supplied publicKey
        // since the peer is unknown. On subsequent registrations, verify against
        // the STORED key to prevent identity takeover.
        const knownKey = this._resolvePeerPublicKey(nodeId);
        const verifyKey = knownKey || publicKey;  // Trust first contact, verify thereafter

        try {
          const sigData = JSON.stringify({ action: 'register', nodeId, networkName, timestamp });
          const valid = this.identity.verify(sigData, signature, verifyKey);
          if (!valid) {
            return res.status(403).json({ error: 'Invalid registration signature' });
          }
        } catch {
          return res.status(403).json({ error: 'Registration signature verification failed' });
        }

        // If we had a stored key and the supplied key differs, reject (identity conflict)
        if (knownKey && publicKey !== knownKey) {
          return res.status(403).json({ error: 'Public key mismatch — identity conflict' });
        }

        if (this.sherpa) {
          this.sherpa.registry.upsert({
            nodeId,
            endpoint: null,
            wsEndpoint: null,
            relayEndpoint: null,
            networkName,
            publicKey,
            capabilities: { ...capabilities, httpRelay: true },
          });
        }

        // Store publicKey for relay peers (used by ANNEX signature verification)
        // Attach to mesh so ANNEX._getPeerPublicKey() can find relay peer keys
        if (!this.mesh._relayPeerKeys) this.mesh._relayPeerKeys = new Map();
        this.mesh._relayPeerKeys.set(nodeId, publicKey);

        // Track relay clients as Map {nodeId → lastSeen} for expiry
        if (!this._relayClients) this._relayClients = new Map();
        this._relayClients.set(nodeId, aguwa.now());

        // Sealed-register handle binding — the mailbox routed this by handle;
        // recompute it from the claimed fields (wormhole-sealed AVOTH, the
        // injective pid idiom) and bind handle→nodeId only if it matches.
        if (req.body._h) {
          try {
            const want = mailboxHandle({
              nodeId,
              kemPublicKey: req.body._kemPub || '',
              nonce: req.body.nonce,
              epoch: req.body.epoch,
            });
            if (want === req.body._h) {
              if (!this._mailboxHandles) this._mailboxHandles = new Map();
              if (!this._mailboxKemPubs) this._mailboxKemPubs = new Map();
              this._mailboxHandles.set(req.body._h, nodeId);
              this._mailboxKemPubs.set(nodeId, req.body._kemPub || null);
              log.info(`Mailbox handle bound ${req.body._h.slice(0, 14)}… → ${peerTag(nodeId)}`);
            } else {
              log.warn(`Mailbox handle mismatch for ${peerTag(nodeId)} — not bound`);
            }
          } catch (e) {
            log.debug(`mailbox handle verify failed: ${e.message}`);
          }
        }

        log.info(`HTTP relay peer registered (verified): ${peerTag(nodeId)}`);
        log.info(`  ⚠ Relay peers use HTTP polling (30s cadence) — reduced throughput & latency vs WebSocket`);
        log.info(`  ⚠ Relay is a firewall-traversal fallback, not the intended full-duplex mesh connection`);
        return res.json({
          success: true,
          nodeId: this.identity.identity.nodeId,
          publicKey: this.identity.identity.publicKey,
        });
      }

      const { messages, senderNodeId, signature, publicKey } = req.body;

      // Sealed batch (bridgebox): the PHP mailbox stored ciphertext; we hold
      // the bridge ML-KEM-768 secret (YAKMESH_BRIDGE_IDENTITY) and open it
      // here. Outer signature binds {sealed, senderNodeId} — same verify path.
      if (req.body.sealed) {
        const { sealed } = req.body;
        if (!senderNodeId || typeof senderNodeId !== 'string') {
          return res.status(400).json({ error: 'senderNodeId required' });
        }
        if (!signature) {
          return res.status(403).json({ error: 'Signed relay batch required' });
        }
        const knownKey = this._resolvePeerPublicKey(senderNodeId);
        if (!knownKey) {
          return res.status(403).json({ error: 'Unknown relay peer — register first' });
        }
        try {
          const sigData = JSON.stringify({ sealed, senderNodeId });
          if (!this.identity.verify(sigData, signature, knownKey)) {
            return res.status(403).json({ error: 'Invalid sealed batch signature' });
          }
        } catch {
          return res.status(403).json({ error: 'Sealed batch signature verification failed' });
        }

        const bridgeIdent = this._loadBridgeIdentity();
        if (!bridgeIdent?.kemSecretKey) {
          return res.status(503).json({ error: 'sealed relay not supported (no bridge identity)' });
        }
        let inner;
        try {
          inner = bridgeOpen(bridgeIdent.kemSecretKey, sealed);
        } catch (e) {
          return res.status(403).json({ error: 'sealed batch open failed' });
        }
        const innerMsgs = Array.isArray(inner?.messages) ? inner.messages : [];
        if (innerMsgs.length > 50) {
          return res.status(400).json({ error: 'Max 50 messages per relay batch' });
        }
        let accepted = 0;
        for (const msg of innerMsgs) {
          if (msg && typeof msg === 'object' && msg.type) {
            try {
              this.mesh.emit(msg.type, msg, null, senderNodeId);
              if (msg.annex && this.mesh.annex) {
                this.mesh.annex._handleAnnexMessage(msg.annex, senderNodeId).catch(err =>
                  log.warn('annex: relay message handling failed', { error: err.message }));
              }
              accepted++;
            } catch { /* skip malformed */ }
          }
        }
        if (this._relayClients && this._relayClients.has(senderNodeId)) {
          this._relayClients.set(senderNodeId, aguwa.now());
        }
        const sealedOutbound = this._drainRelayOutbox(senderNodeId);
        return res.json({
          accepted,
          outbound: sealedOutbound,
          nodeId: this.identity.identity.nodeId,
          publicKey: this.identity.identity.publicKey,
          timestamp: aguwa.now(),
        });
      }

      if (!Array.isArray(messages)) {
        return res.status(400).json({ error: 'messages array required' });
      }
      if (messages.length > 50) {
        return res.status(400).json({ error: 'Max 50 messages per relay batch' });
      }
      if (!senderNodeId || typeof senderNodeId !== 'string') {
        return res.status(400).json({ error: 'senderNodeId required' });
      }

      // Require ML-DSA-65 batch signature — verified against KNOWN peer key
      if (!signature) {
        return res.status(403).json({ error: 'Signed relay batch required' });
      }

      // SECURITY: Look up the sender's STORED public key from our registry.
      // Never verify against an attacker-supplied publicKey in the body.
      const knownBatchKey = this._resolvePeerPublicKey(senderNodeId);
      if (!knownBatchKey) {
        return res.status(403).json({ error: 'Unknown relay peer — register first' });
      }
      try {
        const sigData = JSON.stringify({ messages, senderNodeId });
        const valid = this.identity.verify(sigData, signature, knownBatchKey);
        if (!valid) {
          return res.status(403).json({ error: 'Invalid batch signature' });
        }
      } catch {
        return res.status(403).json({ error: 'Batch signature verification failed' });
      }

      // Process each message through the mesh layer
      let accepted = 0;
      for (const msg of messages) {
        if (msg && typeof msg === 'object' && msg.type) {
          try {
            // Dispatch by msg.type (e.g., 'gossip') — not 'message'
            this.mesh.emit(msg.type, msg, null, senderNodeId);
            // Route ANNEX messages arriving via relay
            if (msg.annex && this.mesh.annex) {
              this.mesh.annex._handleAnnexMessage(msg.annex, senderNodeId).catch(err =>
                log.warn('annex: relay message handling failed', { error: err.message }));
            }
            accepted++;
          } catch {
            // Skip malformed messages
          }
        }
      }

      // Refresh relay client last-seen on poll
      if (this._relayClients && this._relayClients.has(senderNodeId)) {
        this._relayClients.set(senderNodeId, aguwa.now());
      }

      // Return our own pending outbound messages for this sender (bi-directional relay)
      const outbound = this._drainRelayOutbox(senderNodeId);

      res.json({
        accepted,
        outbound,
        nodeId: this.identity.identity.nodeId,
        publicKey: this.identity.identity.publicKey,
        timestamp: aguwa.now(),
      });
    });

    // Retrieve pending relay messages for a specific node (pull-based)
    // ?sealTo=<kem768-pub-hex> wraps the whole drained batch in a bridgebox —
    // the drainer uses it so mailbox out/ queues hold ciphertext only.
    // LOOPBACK ONLY — draining an outbox is a destructive read; anyone who
    // knows a nodeId could otherwise steal/starve that peer's queue.
    app.get('/mesh/relay/:nodeId', (req, res) => {
      const ip = (req.ip || '').replace(/^::ffff:/, '');
      if (ip !== '127.0.0.1' && ip !== '::1') {
        return res.status(403).json({ error: 'drain is loopback-only (drainer interface)' });
      }
      // Param may be a mailbox handle — resolve to nodeId via the binding
      // recorded at sealed-register time.
      const targetId = this._mailboxHandles?.get(req.params.nodeId) || req.params.nodeId;
      const outbound = this._drainRelayOutbox(targetId);
      const sealTo = req.query.sealTo;
      let messages = outbound;
      if (outbound.length > 0 && typeof sealTo === 'string' && sealTo.length === 2368 && /^[0-9a-f]+$/i.test(sealTo)) {
        try {
          messages = [bridgeSeal(sealTo, { messages: outbound })];
        } catch (e) {
          // FAIL-CLOSED: a sealed peer's queue must never leave as plaintext —
          // re-queue and report empty so nothing plaintext reaches the mailbox.
          log.warn(`sealTo drain failed for ${peerTag(req.params.nodeId)} — re-queued, none sent: ${e.message}`);
          for (const m of outbound) this._queueRelayMessage(req.params.nodeId, m);
          messages = [];
        }
      }
      res.json({
        messages,
        nodeId: this.identity.identity.nodeId,
        timestamp: aguwa.now(),
      });
    });

    // ── Mailbox vIP gateway ─────────────────────────────────────────────────
    // The bridge-identity holder fronts the yakmesh.dev mailbox AT its
    // well-known service vIP (vIpFor('relay-mailbox-yakmesh-dev')) on the
    // tunnel subnet. Meshed nodes hit http://<vIP>:3080/mesh/relay.php — the
    // path shape is identical to the public host — and this proxy forwards to
    // the real host. Source IPs on TUN-delivered packets are sender vIPs, so
    // this is inherently mesh-scoped; the host only ever sees our IP.
    // Strict allowlist — the same rule as the MAILBOX_REQ mesh path.
    const mboxProxyGate = (req, res, next) => {
      const ip = (req.ip || '').replace(/^::ffff:/, '');
      if (!ip.startsWith('10.199.') && ip !== '127.0.0.1' && ip !== '::1') {
        return res.status(403).json({ error: 'mesh-scoped endpoint' });
      }
      // modest cap — 6 req / 10s per vIP
      const now = Date.now();
      const hits = (this._mboxProxyRate?.get(ip) || []).filter(t => now - t < 10000);
      if (hits.length >= 6) return res.status(429).json({ error: 'rate limited' });
      hits.push(now);
      (this._mboxProxyRate ||= new Map()).set(ip, hits);
      next();
    };
    const mboxProxy = async (req, res) => {
      if (!this._mailboxPathAllowed(req.originalUrl, req.method)) {
        return res.status(403).json({ error: 'path not allowed' });
      }
      if (!this._mboxBreakerAllow()) {
        return res.status(503).json({ error: 'mailbox upstream breaker open' });
      }
      try {
        const upstream = await fetch(`https://yakmesh.dev${req.originalUrl}`, {
          method: req.method === 'GET' || req.method === 'HEAD' ? req.method : 'POST',
          headers: req.method === 'GET' || req.method === 'HEAD' ? undefined : { 'Content-Type': 'application/json' },
          body: req.method === 'GET' || req.method === 'HEAD' ? undefined : JSON.stringify(req.body ?? {}),
          signal: AbortSignal.timeout(12000),
        });
        this._mboxBreakerTrip(upstream.status);
        const body = await upstream.json().catch(() => null);
        res.status(upstream.status).json(body ?? { error: 'empty upstream' });
      } catch (e) {
        this._mboxBreakerTrip(0);
        res.status(502).json({ error: `mailbox gateway upstream failed: ${e.message}` });
      }
    };
    app.all('/mesh/relay.php', mboxProxyGate, mboxProxy);
    app.all('/mesh/registry.php', mboxProxyGate, mboxProxy);
    app.all('/mesh/servers.json', mboxProxyGate, mboxProxy);
    app.all('/mesh/beacon.php', mboxProxyGate, mboxProxy);
    app.all('/mesh/health.php', mboxProxyGate, mboxProxy);
    app.all('/.well-known/yakmesh/beacon', mboxProxyGate, mboxProxy);

    // Register as an HTTP-relay peer (for nodes that can't do WS)
    // SECURITY: Requires peer auth — prevents phantom peer registration
    app.post('/mesh/relay/register', writeLimiter, requirePeerAuth, (req, res) => {
      const { nodeId, relayEndpoint, publicKey, capabilities } = req.body;

      if (!nodeId || !relayEndpoint) {
        return res.status(400).json({ error: 'nodeId and relayEndpoint required' });
      }

      // Register in SHERPA registry as an HTTP-relay peer
      if (this.sherpa) {
        this.sherpa.registry.upsert({
          nodeId,
          endpoint: relayEndpoint,
          wsEndpoint: null,  // No WS — HTTP relay only
          networkName: this.genesisNetwork?.networkName,
          capabilities: { ...capabilities, httpRelay: true },
        });
      }

      log.info(`HTTP relay peer registered: ${peerTag(nodeId)} via ${relayEndpoint}`);
      res.json({ success: true, nodeId: this.identity.identity.nodeId });
    });

    // Replication stats
    app.get('/replication', (req, res) => {
      res.json(this.replication.getStats());
    });

    // Connect to a peer dynamically
    // SECURITY: Rate limited + URL validation
    app.post('/connect', writeLimiter, requirePeerAuth, async (req, res) => {
      // CLI sends {endpoint}; programmatic callers use {address} — accept both
      const address = req.body.address || req.body.endpoint;

      if (!validateUrl(address)) {
        return res.status(400).json({ error: 'Valid WebSocket URL required (ws:// or wss://)' });
      }

      try {
        await this.mesh.connectToPeer(address);
        res.json({
          success: true,
          message: `Connecting to ${address}`,
          peers: this.mesh.getPeers().length
        });
      } catch (error) {
        res.status(500).json({ error: error.message });
      }
    });

    // Connect to a peer via HTTP relay (firewall traversal fallback)
    app.post('/connect/relay', writeLimiter, requirePeerAuth, async (req, res) => {
      const { relayEndpoint, nodeId } = req.body;

      if (!relayEndpoint || typeof relayEndpoint !== 'string') {
        return res.status(400).json({ error: 'relayEndpoint URL required (e.g. https://yakmesh.dev/mesh/relay.php)' });
      }

      // nodeId is optional — we'll learn it from the registration response
      const candidate = {
        nodeId: nodeId || `relay-${aguwa.now()}`,
        relayEndpoint,
      };

      try {
        await this._registerWithRelay(candidate);
        const relayPollCount = this._relayPollers?.size || 0;
        const relayClientCount = this._relayClients?.size || 0;
        res.json({
          success: true,
          message: `Relay connection established to ${relayEndpoint}`,
          relayPeers: relayPollCount + relayClientCount,
          totalPeers: this.mesh.getPeers().length + relayPollCount + relayClientCount,
        });
      } catch (error) {
        res.status(500).json({ error: error.message });
      }
    });

    // Simple API endpoint for testing replication
    // SECURITY: Rate limited + input validation
    app.post('/data', writeLimiter, requirePeerAuth, (req, res) => {
      const { table, data } = req.body;

      // Validate inputs
      if (!validateString(table, 64)) {
        return res.status(400).json({ error: 'Valid table name required (max 64 chars)' });
      }
      if (!validateObject(data)) {
        return res.status(400).json({ error: 'Data must be an object' });
      }

      // Record the change for replication
      const rowId = data.id || aguwa.now();
      this.replication.recordChange(table, rowId, 'INSERT', data);

      // Spread via gossip protocol
      this.gossip.spreadRumor('data_update', {
        table,
        rowId,
        operation: 'INSERT',
        data,
      });

      res.json({ success: true, rowId });
    });

    // ═══════════════════════════════════════════════════════════════════
    // SERVER DIRECTORY — C2C Lighthouse (public server browser)
    // ═══════════════════════════════════════════════════════════════════

    // List all servers (public — no auth required)
    app.get('/servers', (req, res) => {
      if (!this.serverDirectory) {
        return res.status(503).json({ error: 'Server directory not initialized' });
      }
      const status = req.query.status || null;
      const limit = parseInt(req.query.limit) || 100;
      const directory = this.serverDirectory.getDirectory({ status, limit });
      const stats = this.serverDirectory.getStats();
      res.json({ servers: directory, stats, serverTime: aguwa.now() });
    });

    // Single server detail
    app.get('/servers/:nodeId', (req, res) => {
      if (!this.serverDirectory) {
        return res.status(503).json({ error: 'Server directory not initialized' });
      }
      const server = this.serverDirectory.getServer(req.params.nodeId);
      if (!server) {
        return res.status(404).json({ error: 'Server not found' });
      }
      res.json({ server });
    });

    // Gossip stats
    app.get('/gossip', (req, res) => {
      res.json(this.gossip.getStats());
    });

    // Known peers (discovered via gossip)
    app.get('/discovered', (req, res) => {
      res.json(this.gossip.getKnownPeers());
    });

    // Spread a rumor
    // SECURITY: Rate limited + input validation
    app.post('/rumor', writeLimiter, requirePeerAuth, (req, res) => {
      const { topic, data } = req.body;

      if (!validateString(topic, 64)) {
        return res.status(400).json({ error: 'Valid topic required (max 64 chars)' });
      }
      if (!validateObject(data)) {
        return res.status(400).json({ error: 'Data must be an object' });
      }

      const messageId = this.gossip.spreadRumor(topic, data);
      res.json({ success: true, messageId });
    });

    // Retrieve recent rumors (for MeshBridge HTTP polling)
    // Supports ?since=<timestamp>&topic=<topic> filters
    app.get('/rumors', (req, res) => {
      const since = parseInt(req.query.since) || 0;
      const topic = req.query.topic || null;
      const rumors = this.gossip.getRecentRumors(since, topic);
      res.json({ rumors, serverTime: aguwa.now() });
    });

    // SSE endpoint: real-time push of rumors (replaces polling for MeshBridge)
    // GET /rumors/subscribe?topic=<optional> — Server-Sent Events stream
    // SECURITY: Restricted to localhost (mesh topology leaks if exposed)
    app.get('/rumors/subscribe', (req, res) => {
      // Only allow connections from localhost — SSE is for local MeshBridge, not remote clients
      const remoteAddr = req.socket?.remoteAddress || '';
      const isLocal = remoteAddr === '127.0.0.1' || remoteAddr === '::1' || remoteAddr === '::ffff:127.0.0.1';
      if (!isLocal) {
        return res.status(403).json({ error: 'SSE subscribe restricted to localhost' });
      }

      const topicFilter = req.query.topic || null;

      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        Connection: 'keep-alive',
        'X-Accel-Buffering': 'no',  // Disable nginx buffering
      });
      res.write('retry: 5000\n\n');  // Auto-reconnect after 5s

      // Listener that forwards matching rumors (origin stripped to prevent topology leak)
      const onRumor = (topic, data, _origin) => {
        if (topicFilter && topic !== topicFilter) return;
        const event = JSON.stringify({ topic, data, timestamp: aguwa.now() });
        res.write(`data: ${event}\n\n`);
      };

      // Heartbeat to keep connection alive through proxies
      const heartbeat = setInterval(() => {
        res.write(': heartbeat\n\n');
      }, 15000);

      this.mesh.on('rumor', onRumor);

      req.on('close', () => {
        this.mesh.off('rumor', onRumor);
        clearInterval(heartbeat);
      });
    });

    // =========================================
    // Oracle Endpoints - Self-Verifying Trust
    // =========================================

    // Oracle status and self-integrity verification
    // SECURITY: Hash obfuscated via iO-derived fingerprint (never exposed directly)
    app.get('/oracle/status', (req, res) => {
      if (!this.oracle) {
        return res.status(503).json({ error: 'Oracle not initialized' });
      }

      let integrity;
      try {
        integrity = this.oracle.verifySelfIntegrity();
      } catch (err) {
        integrity = { valid: false, error: err.message };
      }

      // Use network identity fingerprint instead of raw hash
      const networkFingerprint = this.genesisNetwork?.fingerprint || 'not-initialized';

      res.json({
        status: integrity.valid ? 'healthy' : 'compromised',
        integrity: {
          valid: integrity.valid,
          // Omit hash details from response
        },
        networkFingerprint,  // Derived fingerprint (hash never exposed)
        networkName: this.genesisNetwork?.networkName || null,
        networkId: this.genesisNetwork?.networkId || null,
        validationMethods: this.oracle.getValidationMethods(),
        consensusStats: this.consensus?.getStats() || null,
        verifiedPeers: this.codeProof?.getVerifiedPeers() || []
      });
    });

    // =========================================
    // Network Identity (iO Hash Obfuscation)
    // =========================================

    // Get network identity (hash NEVER exposed)
    app.get('/network/identity', (req, res) => {
      if (!this.genesisNetwork) {
        return res.status(503).json({ error: 'Genesis network not initialized' });
      }

      res.json({
        name: this.genesisNetwork.networkName,
        id: this.genesisNetwork.networkId,
        fingerprint: this.genesisNetwork.fingerprint,
        verificationPhrase: this.genesisNetwork.verificationPhrase,
        // Note: raw oracle hash is NEVER included
      });
    });

    // =========================================
    // Identity Backup / Recovery (localhost-only)
    // =========================================

    // Export mnemonic backup (CRITICAL — localhost-only, never expose to network)
    app.post('/identity/backup', writeLimiter, (req, res) => {
      const remoteAddr = req.socket?.remoteAddress || '';
      const isLocal = remoteAddr === '127.0.0.1' || remoteAddr === '::1' || remoteAddr === '::ffff:127.0.0.1';
      if (!isLocal) {
        return res.status(403).json({ error: 'Identity backup restricted to localhost' });
      }

      if (!this.identity?.machineSeed) {
        return res.status(503).json({ error: 'Identity not initialized' });
      }

      try {
        const { password } = req.body || {};
        const result = this.identity.machineSeed.exportMnemonic(password || undefined);
        res.json({
          words: result.words || null,
          encrypted: result.encrypted || null,
          persistentId: this.identity.machineSeed.getPersistentId(),
          wordCount: result.words ? result.words.length : 0,
          warning: 'WRITE THESE WORDS DOWN OFFLINE. This is the ONLY way to recover your identity on new hardware.',
        });
      } catch (e) {
        res.status(500).json({ error: e.message });
      }
    });

    // Verify mnemonic matches current seed (localhost-only)
    app.post('/identity/verify-mnemonic', writeLimiter, (req, res) => {
      const remoteAddr = req.socket?.remoteAddress || '';
      const isLocal = remoteAddr === '127.0.0.1' || remoteAddr === '::1' || remoteAddr === '::ffff:127.0.0.1';
      if (!isLocal) {
        return res.status(403).json({ error: 'Identity verification restricted to localhost' });
      }

      if (!this.identity?.machineSeed) {
        return res.status(503).json({ error: 'Identity not initialized' });
      }

      try {
        const { words } = req.body || {};
        if (!Array.isArray(words) || words.length !== 33) {
          return res.status(400).json({ error: 'Must provide array of 33 mnemonic words' });
        }
        const result = this.identity.machineSeed.verifyMnemonic(words);
        res.json(result);
      } catch (e) {
        res.status(500).json({ error: e.message });
      }
    });

    // Restore identity from mnemonic on new hardware (localhost-only, destructive)
    app.post('/identity/restore', writeLimiter, async (req, res) => {
      const remoteAddr = req.socket?.remoteAddress || '';
      const isLocal = remoteAddr === '127.0.0.1' || remoteAddr === '::1' || remoteAddr === '::ffff:127.0.0.1';
      if (!isLocal) {
        return res.status(403).json({ error: 'Identity restore restricted to localhost' });
      }

      try {
        const { words, encrypted, password } = req.body || {};

        let mnemonicWords = words;

        // If encrypted blob provided, decrypt first
        if (encrypted && password) {
          const MachineSeed = (await import('../identity/machine-seed.js')).default;
          mnemonicWords = MachineSeed.decryptMnemonic(encrypted, password);
        }

        if (!Array.isArray(mnemonicWords) || mnemonicWords.length !== 33) {
          return res.status(400).json({ error: 'Must provide 33 mnemonic words (or encrypted blob + password)' });
        }

        const MachineSeed = (await import('../identity/machine-seed.js')).default;
        const dataDir = this.config?.node?.dataDir || './data';
        const restored = MachineSeed.importFromMnemonic(mnemonicWords, dataDir);

        res.json({
          success: true,
          persistentId: restored.getPersistentId(),
          message: 'Identity restored. Restart the node to use the new identity.',
        });
      } catch (e) {
        res.status(500).json({ error: e.message });
      }
    });

    // =========================================
    // Anti-Cheat: Signing API (localhost-only, Tier 3 fallback)
    // =========================================
    // C2C and yakapp can request ML-DSA-65 signatures via HTTP when the
    // named pipe isn't available. Localhost-only to prevent remote abuse.

    app.post('/sign', writeLimiter, (req, res) => {
      const remoteAddr = req.socket?.remoteAddress || '';
      const isLocal = remoteAddr === '127.0.0.1' || remoteAddr === '::1' || remoteAddr === '::ffff:127.0.0.1';
      if (!isLocal) {
        return res.status(403).json({ error: 'Signing restricted to localhost' });
      }

      if (!this.identity?.identity) {
        return res.status(503).json({ error: 'Identity not initialized' });
      }

      const { message } = req.body;
      if (!message || typeof message !== 'string') {
        return res.status(400).json({ error: 'message (string) required' });
      }
      if (message.length > 65536) {
        return res.status(400).json({ error: 'message too large (max 64KB)' });
      }

      try {
        const signature = this.identity.sign(message);
        res.json({
          signature,
          publicKey: this.identity.identity.publicKey,
          persistentId: this.identity.identity.persistentId || null,
          algorithm: 'ML-DSA-65',
        });
      } catch (e) {
        res.status(500).json({ error: `Signing failed: ${e.message}` });
      }
    });

    // Verify a signature (public — anyone can verify, only localhost can sign)
    app.post('/sign/verify', (req, res) => {
      const { message, signature, publicKey } = req.body;
      if (!message || !signature || !publicKey) {
        return res.status(400).json({ error: 'message, signature, and publicKey required' });
      }

      try {
        const valid = this.identity.verify(message, signature, publicKey);
        res.json({ valid, algorithm: 'ML-DSA-65' });
      } catch (e) {
        res.json({ valid: false, error: e.message });
      }
    });

    // Get handshake payload (for peer connection)
    app.get('/network/handshake', (req, res) => {
      if (!this.genesisNetwork) {
        return res.status(503).json({ error: 'Genesis network not initialized' });
      }

      res.json(this.genesisNetwork.createHandshake());
    });

    // Verify a peer's handshake
    // SECURITY: Input validation + peer auth
    app.post('/network/verify', writeLimiter, requirePeerAuth, (req, res) => {
      if (!this.genesisNetwork) {
        return res.status(503).json({ error: 'Genesis network not initialized' });
      }

      const { handshake } = req.body;
      if (!validateObject(handshake)) {
        return res.status(400).json({ error: 'Valid handshake object required' });
      }
      if (!handshake.name || !handshake.fingerprint) {
        return res.status(400).json({ error: 'Handshake must include name and fingerprint' });
      }

      const result = this.genesisNetwork.verifyHandshake(handshake);
      res.json(result);
    });

    // Get network status (peers by compatibility)
    app.get('/network/status', (req, res) => {
      if (!this.genesisNetwork) {
        return res.status(503).json({ error: 'Genesis network not initialized' });
      }

      res.json(this.genesisNetwork.getStatus());
    });

    // Register a peer via handshake
    // SECURITY: Rate limited + input validation
    app.post('/network/register-peer', writeLimiter, requirePeerAuth, (req, res) => {
      if (!this.genesisNetwork) {
        return res.status(503).json({ error: 'Genesis network not initialized' });
      }

      const { peerId, handshake } = req.body;
      if (!validateString(peerId, 128)) {
        return res.status(400).json({ error: 'Valid peerId required (max 128 chars)' });
      }
      if (!validateObject(handshake) || !handshake.name || !handshake.fingerprint) {
        return res.status(400).json({ error: 'Valid handshake with name and fingerprint required' });
      }

      const compatible = this.genesisNetwork.registerPeer(peerId, handshake);
      res.json({
        registered: true,
        compatible,
        networkMatch: compatible ? 'same' : 'different',
      });
    });

    // Initiate code-proof challenge for a peer
    // SECURITY: Rate limited + peer auth + input validation
    app.post('/oracle/challenge', writeLimiter, requirePeerAuth, (req, res) => {
      const { peerId } = req.body;

      if (!validateString(peerId, 128)) {
        return res.status(400).json({ error: 'Valid peerId required (max 128 chars)' });
      }

      if (!this.codeProof) {
        return res.status(503).json({ error: 'Code proof protocol not initialized' });
      }

      const challenge = this.codeProof.generateChallenge(peerId);

      // Spread challenge via gossip
      this.gossip.spreadRumor('code_proof_challenge', challenge);

      res.json({
        success: true,
        challengeId: challenge.challengeId,
        message: `Challenge sent to peer ${peerTag(peerId)}`
      });
    });

    // Get verified peers list
    app.get('/oracle/peers', (req, res) => {
      if (!this.codeProof) {
        return res.status(503).json({ error: 'Code proof protocol not initialized' });
      }

      res.json({
        verifiedPeers: this.codeProof.getVerifiedPeers(),
        pendingChallenges: this.codeProof.getPendingChallenges()
      });
    });

    // Submit oracle-validated content
    // SECURITY: Rate limited + peer auth + input validation + hash obfuscation
    app.post('/oracle/submit', writeLimiter, requirePeerAuth, async (req, res) => {
      const { type, content } = req.body;

      if (!validateString(type, 64)) {
        return res.status(400).json({ error: 'Valid type required (max 64 chars)' });
      }
      if (!validateObject(content)) {
        return res.status(400).json({ error: 'Content must be an object' });
      }

      if (!this.oracle || !this.consensus) {
        return res.status(503).json({ error: 'Oracle system not initialized' });
      }

      try {
        // Validate through oracle
        const validation = await this.oracle.validate(type, content);

        if (!validation.valid) {
          return res.status(400).json({
            success: false,
            error: 'Validation failed',
            details: validation.errors
          });
        }

        // Create sealed package - SECURITY: Use fingerprint, not raw hash
        const sealedPackage = {
          type,
          content,
          contentHash: validation.contentHash,
          validatorFingerprint: this.genesisNetwork?.fingerprint || 'local',  // Never expose raw hash
          timestamp: aguwa.now(),
          signature: this.identity.sign(validation.contentHash)
        };

        // Submit to consensus
        const consensusResult = this.consensus.proposeData(type, sealedPackage);

        // Spread to network
        this.gossip.spreadRumor('oracle_content', {
          sealedPackage,
          attestations: [consensusResult.attestation]
        });

        res.json({
          success: true,
          contentHash: validation.contentHash,
          consensusId: consensusResult.proposalId,
          status: 'pending_consensus'
        });
      } catch (error) {
        res.status(500).json({ error: error.message });
      }
    });

    // Get consensus statistics
    app.get('/oracle/consensus', (req, res) => {
      if (!this.consensus) {
        return res.status(503).json({ error: 'Consensus engine not initialized' });
      }

      res.json(this.consensus.getStats());
    });

    // Resolve conflicts manually (admin endpoint)
    // SECURITY: Peer auth required — admin action
    app.post('/oracle/resolve', writeLimiter, requirePeerAuth, (req, res) => {
      if (!this.consensus) {
        return res.status(503).json({ error: 'Consensus engine not initialized' });
      }

      const resolved = this.consensus.resolveConflicts();
      res.json({
        success: true,
        resolved: resolved.length,
        details: resolved
      });
    });

    // =========================================
    // Metrics Endpoint - Dashboard Data
    // =========================================

    app.get('/metrics', (req, res) => {
      const startTime = this._startTime || aguwa.now();
      const uptime = Math.floor((aguwa.now() - startTime) / 1000);

      // Crypto configuration (imported at top of file)
      let cryptoInfo = null;
      try {
        // Dynamic import not needed - use the imported module
        cryptoInfo = this._cryptoSummary || {
          levelName: 'NIST Level 3',
          signatureAlgorithm: 'ML-DSA-65',
          backupSignatureAlgorithm: 'SLH-DSA-SHA2-192f',
          kemAlgorithm: 'ML-KEM-768',
          classicalSecurity: '192-bit',
          quantumSecurity: '128-bit',
          routingSecurity: '256-bit (162T)',
          nistStandards: ['FIPS 203 (ML-KEM)', 'FIPS 204 (ML-DSA)', 'FIPS 205 (SLH-DSA)'],
        };
      } catch (e) {
        cryptoInfo = { error: 'Could not load crypto config' };
      }

      // Time source info
      let timeInfo = null;
      if (this.timeSource) {
        const status = this.timeSource.getStatus();
        timeInfo = {
          trustLevel: status.trustLevel,
          stratum: status.stratum,
          phaseTolerance: status.phaseTolerance,
          hasAtomicTime: this.timeSource.hasAtomicTime(),
          hasHighPrecisionTime: this.timeSource.hasHighPrecisionTime(),
        };
      }

      // Oracle status
      let oracleInfo = null;
      if (this.oracle) {
        let integrity;
        try {
          integrity = this.oracle.verifySelfIntegrity();
        } catch (err) {
          // INTEGRITY VIOLATION — surface as compromised, not a 500.
          integrity = { valid: false, error: err.message };
        }
        oracleInfo = {
          status: integrity.valid ? 'healthy' : 'compromised',
          valid: integrity.valid,
          networkName: this.genesisNetwork?.networkName || null,
          networkId: this.genesisNetwork?.networkId || null,
          fingerprint: this.genesisNetwork?.fingerprint || null,
          verifiedPeers: this.codeProof?.getVerifiedPeers()?.length || 0,
        };
      }

      // Mesh stats
      const peerCount = this.mesh?.getPeers()?.length || 0;
      const gossipStats = this.gossip?.getStats() || null;

      // NAMCHE security gate status (v2.0)
      let namcheInfo = null;
      if (this.namcheGateway) {
        namcheInfo = this.namcheGateway.getStatus();
      } else {
        // Show gate definitions even if not initialized
        namcheInfo = {
          gates: GATE_NAMES,
          status: 'uninitialized',
          gateCount: 7,
        };
      }

      // DOKO identity status (v2.0) — same dashboard contract as the
      // WS snapshot: status/count/verified/types[] + raw stats fields.
      let dokoInfo = null;
      if (this.dokoRegistry) {
        const stats = this.dokoRegistry.getStats();
        dokoInfo = {
          ...stats,
          status: 'active',
          count: stats.total,
          types: Object.keys(stats.byType || {}).filter(t => stats.byType[t] > 0),
        };
      } else {
        dokoInfo = {
          status: 'uninitialized',
          types: Object.keys(DOKOTypes),
        };
      }

      // Website adapter status (v2.0)
      let websiteInfo = null;
      if (this.websiteAdapter) {
        // Count unique websites by domain (not replicated manifests)
        const uniqueSites = this.websiteAdapter.domains.size || 1; // At least our own site
        websiteInfo = {
          status: 'active',
          websites: this.websiteAdapter.manifests.size,  // Total manifests (replicas from all nodes)
          uniqueSites,                                    // Actual unique sites by domain
          domains: this.websiteAdapter.domains.size,
          filesServed: this.websiteAdapter.stats.filesServed,
          bytesServed: this.websiteAdapter.stats.bytesServed,
        };
      } else {
        websiteInfo = { status: 'uninitialized' };
      }

      // Same 3.5.x surfaces the WS snapshot carries — the dashboard REST
      // refresh path reads metrics.accel/seva/aguwa/avoth/karma too.
      let accelInfo = null, sevaInfo = null, aguwaInfo = null, avothInfo = null, karmaInfo = null;
      try { accelInfo = accel.getStatus(); } catch { }
      try { sevaInfo = this.seva?.getStats?.() || null; } catch { }
      try {
        aguwaInfo = {
          orderParameter: aguwa.orderParameter(),
          actEpochBuffer: aguwa.getACTEpochBuffer?.() ?? null,
          epoch: avothBridge.currentEpoch?.() ?? null,
          pendingACT: this._pendingACTProposal || null,
        };
      } catch { }
      try {
        avothInfo = {
          available: avothBridge.lastKnownAvailable?.() ?? null,
          epoch: avothBridge.currentEpoch?.() ?? null,
        };
      } catch { }
      try { karmaInfo = this.karmaModel?.getStats?.() || null; } catch { }

      res.json({
        node: {
          id: this.identity?.identity?.nodeId || null,
          name: this.config?.node?.name || 'unknown',
          version: PKG_VERSION,
          uptime,
          uptimeFormatted: formatUptime(uptime),
        },
        crypto: cryptoInfo,
        time: timeInfo,
        oracle: oracleInfo,
        security: {
          namche: namcheInfo,
          doko: dokoInfo,
        },
        website: websiteInfo,
        network: {
          peers: peerCount,
          gossip: gossipStats,
        },
        accel: accelInfo,
        seva: sevaInfo,
        aguwa: aguwaInfo,
        avoth: avothInfo,
        karma: karmaInfo,
        supervised: process.env.YAKMESH_SUPERVISED === '1',
        timestamp: new Date().toISOString(),
      });
    });

    // =========================================
    // Time Source Endpoints - Precision Timing
    // =========================================

    // Get time source status
    app.get('/time/status', (req, res) => {
      if (!this.timeSource) {
        return res.status(503).json({ error: 'Time source detector not initialized' });
      }

      const status = this.timeSource.getStatus();
      status.aguwa = aguwa.getStatus();
      res.json(status);
    });

    // AGUWA Kuramoto oscillator status + Sybil defense
    app.get('/time/aguwa', (req, res) => {
      const status = aguwa.getStatus();
      const divergent = aguwa.detectDivergentPeers();
      res.json({ ...status, divergentPeers: divergent });
    });

    // Force re-detection of time sources
    app.get('/time/detect', (req, res) => {
      if (!this.timeSource) {
        return res.status(503).json({ error: 'Time source detector not initialized' });
      }

      const results = this.timeSource.detect();

      // Update phase config if trust level changed
      if (results.trustLevel) {
        setTimeSourceConfig(results.trustLevel);
      }

      res.json(results);
    });

    // Get phase configuration based on time source
    app.get('/time/phase-config', (req, res) => {
      if (!this.timeSource) {
        return res.status(503).json({ error: 'Time source detector not initialized' });
      }

      const phaseConfig = createPhaseConfig(this.timeSource);
      const activeConfig = getActiveConfig();

      res.json({
        ...phaseConfig,
        activePhaseConfig: activeConfig,
      });
    });

    // Get time source capabilities
    app.get('/time/capabilities', (req, res) => {
      if (!this.timeSource) {
        return res.status(503).json({ error: 'Time source detector not initialized' });
      }

      const status = this.timeSource.getStatus();
      const phaseConfig = createPhaseConfig(this.timeSource);

      res.json({
        trustLevel: status.trustLevel,
        stratum: status.stratum,
        canBeTimeOracle: phaseConfig.capabilities.canBeTimeOracle,
        canValidateTightPhase: phaseConfig.capabilities.canValidateTightPhase,
        canParticipateInConsensus: phaseConfig.capabilities.canParticipateInConsensus,
        hasAtomicTime: this.timeSource.hasAtomicTime(),
        hasHighPrecisionTime: this.timeSource.hasHighPrecisionTime(),
        phaseTolerance: status.phaseTolerance,
        epochDuration: phaseConfig.epochDurationHours,
        gracePeriod: phaseConfig.gracePeriodMinutes,
      });
    });

    // =========================================
    // Public Time API — GPS Time for the World
    // =========================================
    // These endpoints serve live GPS time from the MA-902 grandmaster clock.
    // On the LAN node: data comes directly from SNMP. On meshed Hostinger node:
    // data arrives via mesh peering with the LAN grandmaster.
    // The landing page at yakmesh.dev/time/ polls these endpoints.

    app.get('/api/time', (req, res) => {
      const now = aguwa.now();
      const status = this.timeSource?.getStatus() || {};
      const sats = status.satellites || status.ma902?.satellites || {};
      const locked = status.trustLevel === 'gps' || status.trustLevel === 'atomic';

      // Mesh grandmaster reference (received via time:heartbeat gossip)
      const meshRef = this.meshTimeReference;
      const hasMeshGrandmaster = meshRef && meshRef.lock && (aguwa.now() - meshRef.receivedAt < 120_000);

      // Effective source: local GPS if available, else mesh grandmaster, else system
      const effectiveStratum = locked ? 1 : (hasMeshGrandmaster ? meshRef.stratum : 2);
      const effectiveSource = locked ? 'MA-902/S-C1 GPS' :
        (hasMeshGrandmaster ? `mesh/${meshRef.nodeName || peerTag(meshRef.fromNodeId)}` : 'system');
      const effectiveAccuracy = locked ? 1 : (hasMeshGrandmaster ? (meshRef.accuracy_ms ?? 5) : 50);
      const effectiveQuality = locked ? 'excellent' : (hasMeshGrandmaster ? 'mesh-synced' : 'degraded');
      const effectiveLock = locked || (hasMeshGrandmaster && meshRef.lock);

      res.set({
        'Access-Control-Allow-Origin': '*',
        'Cache-Control': 'no-store, no-cache, must-revalidate',
        'X-Yakmesh-Time': (now / 1000).toFixed(3),
        'X-Yakmesh-Stratum': String(effectiveStratum),
        'X-Yakmesh-Source': effectiveSource,
      });

      const body = {
        iso: new Date(now).toISOString(),
        unix: now / 1000,
        unix_ms: now,
        stratum: effectiveStratum,
        source: effectiveSource,
        accuracy_ms: effectiveAccuracy,
        leap_indicator: 0,
        satellites: {
          visible: locked ? (sats.visible ?? 0) : (hasMeshGrandmaster ? (meshRef.satellites?.visible ?? 0) : 0),
          used: locked ? (sats.used ?? 0) : (hasMeshGrandmaster ? (meshRef.satellites?.used ?? 0) : 0),
          tracking: locked ? (sats.tracking ?? 0) : (hasMeshGrandmaster ? (meshRef.satellites?.tracking ?? 0) : 0),
          constellations: locked ? (sats.constellations ?? []) : (hasMeshGrandmaster ? (meshRef.satellites?.constellations ?? []) : []),
        },
        lock: effectiveLock,
        quality: effectiveQuality,
        offset_ns: status.offset ?? 0,
        reference_id: locked ? 'GPS' : (hasMeshGrandmaster ? 'MESH' : 'SYS'),
        // Public NTP server (always available — points to MA-902 grandmaster)
        public_ntp: 'time.yakmesh.dev',
      };

      // If this node isn't GPS-backed but has a mesh grandmaster, include its data
      if (!locked && hasMeshGrandmaster) {
        body.mesh_grandmaster = {
          nodeId: meshRef.fromNodeId,
          nodeName: meshRef.nodeName,
          stratum: meshRef.stratum,
          lock: meshRef.lock,
          satellites: meshRef.satellites,
          ma902: meshRef.ma902 || null,
          trustLevel: meshRef.trustLevel,
          publicNtp: meshRef.publicNtp,
          age_ms: aguwa.now() - meshRef.receivedAt,
        };
      }

      res.json(body);
    });

    app.get('/api/mesh-health', (req, res) => {
      res.set({ 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'no-store' });
      res.json(aguwa.getStatus());
    });

    app.get('/api/time/simple', (req, res) => {
      const now = aguwa.now();
      const status = this.timeSource?.getStatus() || {};
      const locked = status.trustLevel === 'gps' || status.trustLevel === 'atomic';
      const meshRef = this.meshTimeReference;
      const hasMeshGM = meshRef && meshRef.lock && (aguwa.now() - meshRef.receivedAt < 120_000);
      const eff = locked ? 1 : (hasMeshGM ? meshRef.stratum : 2);
      const q = locked ? 'excellent' : (hasMeshGM ? 'mesh-synced' : 'degraded');
      res.set({ 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'no-store' });
      res.json({ t: now, s: eff, q, ntp: 'time.yakmesh.dev' });
    });

    app.get('/api/health', (req, res) => {
      const status = this.timeSource?.getStatus() || {};
      const sats = status.satellites || status.ma902?.satellites || {};
      const locked = status.trustLevel === 'gps' || status.trustLevel === 'atomic';
      const meshRef = this.meshTimeReference;
      const hasMeshGM = meshRef && meshRef.lock && (aguwa.now() - meshRef.receivedAt < 120_000);
      const effectiveStatus = locked ? 'healthy' : (hasMeshGM ? 'mesh-synced' : 'degraded');

      res.set({ 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'no-store' });
      res.json({
        status: effectiveStatus,
        lock: locked,
        satellites_visible: sats.visible ?? 0,
        satellites_used: sats.used ?? 0,
        constellations: sats.constellations ?? [],
        alarm: status.alarm ?? false,
        quality: locked ? 'excellent' : (hasMeshGM ? 'mesh-synced' : 'degraded'),
        trust_level: status.trustLevel ?? 'unknown',
        mesh_grandmaster: hasMeshGM ? {
          nodeName: meshRef.nodeName,
          stratum: meshRef.stratum,
          lock: meshRef.lock,
          satellites_used: meshRef.satellites?.used ?? 0,
          publicNtp: meshRef.publicNtp,
          age_ms: aguwa.now() - meshRef.receivedAt,
        } : null,
        public_ntp: 'time.yakmesh.dev',
      });
    });

    // =========================================
    // SANGHA Collective Status (v3.0)
    // =========================================

    // Get SANGHA collective status
    app.get('/api/sangha', (req, res) => {
      if (!this.sangha) {
        return res.status(503).json({ error: 'SANGHA not initialized' });
      }
      res.set({ 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'no-store' });
      res.json(this.sangha.getStatus());
    });

    // Get recent antibody circulations
    app.get('/api/sangha/circulations', (req, res) => {
      if (!this.sangha) {
        return res.status(503).json({ error: 'SANGHA not initialized' });
      }
      const count = Math.min(parseInt(req.query.count) || 10, 100);
      res.set({ 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'no-store' });
      res.json({
        circulations: this.sangha.getRecentCirculations(count),
        status: this.sangha.getStatus(),
      });
    });

    // Trigger manual circulation (for testing)
    app.post('/api/sangha/circulate', async (req, res) => {
      if (!this.sangha) {
        return res.status(503).json({ error: 'SANGHA not initialized' });
      }
      try {
        const result = await this.sangha.circulate();
        res.json({ success: true, result });
      } catch (e) {
        res.status(500).json({ error: e.message });
      }
    });

    // =========================================
    // NAMCHE Security Gate Endpoints (v2.0)
    // =========================================

    // Get all gate statuses
    app.get('/security/namche/gates', (req, res) => {
      if (!this.namcheGateway) {
        return res.json({
          status: 'uninitialized',
          gates: GATE_NAMES.map((name, index) => ({
            gate: index + 1,
            name,
            status: 'pending',
            icon: ['🗝️', '🧩', '🔐', '🌐', '⚡', '🔮', '🏔️'][index]
          }))
        });
      }
      res.json(this.namcheGateway.getStatus());
    });

    // Verify a specific gate
    // SECURITY: Peer auth — only known peers can trigger gate verification
    app.post('/security/namche/verify/:gate', writeLimiter, requirePeerAuth, (req, res) => {
      const gateNum = parseInt(req.params.gate);
      if (gateNum < 1 || gateNum > 7) {
        return res.status(400).json({ error: 'Gate must be 1-7' });
      }

      if (!this.namcheGateway) {
        return res.status(503).json({ error: 'NAMCHE gateway not initialized' });
      }

      const result = this.namcheGateway.verifyGate(gateNum, req.body);
      res.json({
        gate: gateNum,
        name: GATE_NAMES[gateNum - 1],
        ...result
      });
    });

    // Get comprehensive security status
    app.get('/security/status', (req, res) => {
      let oracleIntegrity = null;
      try {
        oracleIntegrity = this.oracle?.verifySelfIntegrity();
      } catch (err) {
        oracleIntegrity = { valid: false, error: err.message };
      }

      res.json({
        namche: this.namcheGateway?.getStatus() || { status: 'uninitialized' },
        doko: this.dokoRegistry?.getStats() || { status: 'uninitialized' },
        oracle: {
          valid: oracleIntegrity?.valid || false,
          status: oracleIntegrity?.valid ? 'healthy' : 'unknown',
        },
        crypto: {
          signatures: 'ML-DSA-65 (FIPS 204)',
          keyExchange: 'ML-KEM-768 (FIPS 203)',
          backup: 'SLH-DSA-SHA2-192f (FIPS 205)',
          level: 'NIST Level 3',
        },
        timestamp: new Date().toISOString(),
      });
    });

    // =========================================
    // DOKO Identity Endpoints (v2.0)
    // =========================================

    // Get DOKO registry stats
    app.get('/security/doko/stats', (req, res) => {
      if (!this.dokoRegistry) {
        return res.json({
          status: 'uninitialized',
          types: Object.keys(DOKOTypes),
          description: 'Decentralized On-chain Key Ownership'
        });
      }
      res.json(this.dokoRegistry.getStats());
    });

    // List identities (limited info)
    app.get('/security/doko/identities', (req, res) => {
      if (!this.dokoRegistry) {
        return res.status(503).json({ error: 'DOKO registry not initialized' });
      }

      const type = req.query.type || null;
      const identities = type
        ? this.dokoRegistry.getByType(type)
        : [...this.dokoRegistry.documents.values()];
      res.json({
        count: identities.length,
        type: type || 'all',
        identities: identities.map(doc => ({
          id: doc.dokoId,
          type: doc.type,
          created: doc.created,
          expires: doc.expires,
        }))
      });
    });

    // Export a full DOKO document by id — loopback only. KHATA announce
    // and peer seeding need the signed document, not the summary; the
    // doc is self-signed so export leaks nothing beyond the pubkey.
    app.get('/security/doko/document/:id', (req, res) => {
      if (!isLoopback(req)) return res.status(403).json({ error: 'loopback only' });
      if (!this.dokoRegistry) {
        return res.status(503).json({ error: 'DOKO registry not initialized' });
      }
      const doc = this.dokoRegistry.documents.get(req.params.id);
      if (!doc) return res.status(404).json({ error: 'doko not found' });
      res.json({ doko: doc.toJSON ? doc.toJSON() : doc });
    });

    // Verify an identity
    // SECURITY: Peer auth — only known peers can request identity verification
    app.post('/security/doko/verify', writeLimiter, requirePeerAuth, (req, res) => {
      if (!this.dokoRegistry) {
        return res.status(503).json({ error: 'DOKO registry not initialized' });
      }

      const { id, challenge, signature } = req.body;
      if (!id || !challenge || !signature) {
        return res.status(400).json({ error: 'Missing id, challenge, or signature' });
      }

      // Proof-of-possession: the caller must hold the DOKO's secret key —
      // signature over the supplied challenge verifies against the DOKO's
      // stored public key.
      const doko = this.dokoRegistry.get(id);
      if (!doko) {
        return res.status(404).json({ verified: false, error: 'Unknown DOKO id' });
      }
      const valid = this.identity.verify(String(challenge), signature, doko.publicKey);
      res.json({ verified: !!valid, dokoId: doko.dokoId });
    });

    // Register a DOKO document — full validation (signature, expiry, structure)
    // via DOKOValidator inside store.add(). Peer-authed: only known peers may
    // publish identities into the registry.
    app.post('/security/doko/register', writeLimiter, requirePeerAuth, (req, res) => {
      if (!this.dokoRegistry) {
        return res.status(503).json({ error: 'DOKO registry not initialized' });
      }
      const doko = req.body?.doko;
      if (!doko || typeof doko !== 'object') {
        return res.status(400).json({ error: 'Missing doko document' });
      }
      // Loopback = the local operator (trusted: seeding, tooling).
      // Peer-authed registrations are strict — a foreign doc may not
      // overwrite an existing persistentId binding (squat protection).
      const result = this.dokoRegistry.add(doko, { local: isLoopback(req) });
      if (!result.success) {
        return res.status(422).json(result);
      }
      res.json(result);
    });

    // =========================================
    // Geographic Proof Endpoints (v2.5.0)
    // Speed-of-Light Exclusion Zones
    // =========================================

    // Get geo proof status
    app.get('/geo/status', (req, res) => {
      const timeSourceStatus = this.timeSource?.getStatus() || null;

      // Initialize geo proof service lazily if needed
      this._ensureGeoProofService();

      const service = this.geoProofService;

      res.json({
        timeSource: timeSourceStatus ? {
          type: timeSourceStatus.trustLevel,
          quality: timeSourceStatus.stratum,
          precision: timeSourceStatus.phaseTolerance,
        } : null,
        landmarks: {
          count: service?.landmarkRegistry?.landmarks?.size || 0,
          verified: service ? Array.from(service.landmarkRegistry?.landmarks?.values() || []).filter(l => l.verified).length : 0,
        },
        zones: {
          active: service?.myProof?.zones?.length || 0,
          total: service?.myProof?.zones?.length || 0,
        },
        myProof: service?.myProof ? {
          confidence: service.myProof.confidence,
          zoneCount: service.myProof.zones?.length || 0,
          lastRttMs: service.myProof.zones?.[0]?.rttMs || null,
          expiresAt: service.myProof.timestamp + GEO_PROOF_CONFIG.proofValidityMs,
        } : null,
        physics: {
          speedOfLightVacuum: LIGHT_SPEED.VACUUM_KM_S,
          speedOfLightFiber: LIGHT_SPEED.FIBER_KM_S,
          fiberRefractionIndex: LIGHT_SPEED.FIBER_FACTOR,
        },
      });
    });

    // List landmarks
    app.get('/geo/landmarks', (req, res) => {
      // Initialize geo proof service lazily if needed
      this._ensureGeoProofService();

      const service = this.geoProofService;
      if (!service) {
        return res.json({ landmarks: [], message: 'Geographic proof service not initialized' });
      }

      const verifiedOnly = req.query.verified === 'true';
      let landmarks = Array.from(service.landmarkRegistry.landmarks.values());

      if (verifiedOnly) {
        landmarks = landmarks.filter(l => l.verified);
      }

      res.json({
        landmarks: landmarks.map(lm => ({
          nodeId: lm.nodeId,
          name: lm.name || `Landmark ${peerTag(lm.nodeId)}`,
          lat: lm.lat,
          lon: lm.lon,
          tier: lm.tier,
          verified: lm.verified || false,
          lastRttMs: lm.lastRttMs || null,
          lastSeen: lm.lastSeen || null,
        })),
        count: landmarks.length,
      });
    });

    // Add a landmark
    // SECURITY: Peer auth — prevent phantom landmark injection
    app.post('/geo/landmarks', writeLimiter, requirePeerAuth, (req, res) => {
      const { name, lat, lon, nodeId, endpoint } = req.body;

      if (typeof lat !== 'number' || typeof lon !== 'number') {
        return res.status(400).json({ error: 'lat and lon must be numbers' });
      }
      if (lat < -90 || lat > 90 || lon < -180 || lon > 180) {
        return res.status(400).json({ error: 'Invalid coordinates' });
      }

      // Initialize geo proof service lazily if needed
      this._ensureGeoProofService();

      const service = this.geoProofService;
      if (!service) {
        return res.status(503).json({ error: 'Geographic proof service not initialized' });
      }

      const landmarkId = nodeId || `landmark-${aguwa.now()}`;
      service.landmarkRegistry.addLandmark(landmarkId, lat, lon, {
        name,
        endpoint,
        verified: false,
        addedManually: true,
      });

      res.json({ success: true, landmarkId, name, lat, lon });
    });

    // List exclusion zones
    app.get('/geo/zones', (req, res) => {
      if (!this.geoProofService) {
        return res.json({ zones: [], message: 'No geographic proof established' });
      }

      const proof = this.geoProofService.myProof;
      if (!proof || !proof.zones) {
        return res.json({ zones: [], message: 'No exclusion zones established' });
      }

      const zones = proof.zones.map(zone => {
        const landmark = this.geoProofService.landmarkRegistry.getLandmark(zone.landmarkId);
        return {
          landmarkId: zone.landmarkId,
          landmarkName: landmark?.name || null,
          lat: landmark?.lat || null,
          lon: landmark?.lon || null,
          radiusKm: zone.minDistanceKm,
          rttMs: zone.rttMs,
          measuredAt: zone.measuredAt,
        };
      });

      res.json({ zones, count: zones.length });
    });

    // Generate geographic proof
    // SECURITY: Peer auth required for proof generation
    app.post('/geo/prove', writeLimiter, requirePeerAuth, async (req, res) => {
      const { force } = req.body || {};

      // Initialize geo proof service lazily if needed
      this._ensureGeoProofService();

      const service = this.geoProofService;
      if (!service) {
        return res.status(503).json({
          success: false,
          error: 'Geographic proof service not initialized',
          reason: 'Time source or identity not available'
        });
      }

      try {
        // Get all landmarks to measure
        const landmarks = Array.from(service.landmarkRegistry.landmarks.values());

        if (landmarks.length === 0) {
          return res.json({
            success: false,
            error: 'No landmarks available',
            reason: 'Add landmarks via KHATA gossip or manually with POST /geo/landmarks'
          });
        }

        // Real RTT measurements — HTTP beacon fetch per landmark — then
        // generateProof() builds exclusion zones from the measurement cache
        // (which also folds in AGUWA heartbeat-derived distance bounds).
        const results = await service.measureAllLandmarks();
        const measured = results.filter(r => r.success).length;
        if (measured === 0) {
          return res.json({
            success: false,
            error: 'No landmark measurements succeeded',
            results,
          });
        }

        const proof = service.generateProof();

        res.json({
          success: true,
          proof: {
            confidence: proof.confidence,
            zoneCount: proof.exclusionZones?.length || 0,
            timeSource: service.timeSourceDetector?.getStatus()?.trustLevel || 'UNKNOWN',
            expiresAt: proof.timestamp + GEO_PROOF_CONFIG.proofValidityMs,
            zones: (proof.exclusionZones || []).map(z => ({
              landmarkName: z.landmarkName || peerTag(z.landmarkId),
              radiusKm: z.minDistanceKm,
              rttMs: z.rttMs,
            })),
            measurements: results,
          },
        });
      } catch (error) {
        res.status(500).json({ success: false, error: error.message });
      }
    });

    // Verify another node's geographic claims using PRAMAAN physics
    // Accepts either a nodeId (lookup cached proof) or a full proof payload
    app.post('/geo/verify', writeLimiter, async (req, res) => {
      const { nodeId, proof: proofData } = req.body;

      if (!nodeId && !proofData) {
        return res.status(400).json({ error: 'nodeId or proof required' });
      }

      if (!this.geoProofService) {
        return res.status(503).json({
          verified: false,
          reason: 'Geographic proof service not initialized'
        });
      }

      try {
        // Deserialize the peer's proof
        let peerProof;
        if (proofData) {
          // Direct proof submission — deserialize and verify
          peerProof = GeographicProof.deserialize(proofData);
        } else {
          // Look up cached proof from gossip
          peerProof = this.geoProofService.proofs.get(nodeId);
          if (!peerProof) {
            return res.json({
              verified: false,
              nodeId,
              reason: 'No geo-proof available for this node. Request via gossip first.',
              confidence: 0,
            });
          }
        }

        // ── PRAMAAN Verification: Physics-based consistency checks ──
        const verificationResults = [];
        let sharedLandmarks = 0;
        let physicsViolations = 0;
        const ourMeasurements = this.geoProofService.measurementCache;

        for (const zone of peerProof.exclusionZones) {
          const result = {
            landmarkId: zone.landmarkId,
            landmarkName: zone.landmarkName,
            claimedRttMs: zone.rttMs,
            claimedMinDistanceKm: zone.minDistanceKm,
            valid: true,
            checks: [],
          };

          // Check 1: RTT must be positive and physically plausible
          if (zone.rttMs == null || zone.rttMs <= 0) {
            result.valid = false;
            result.checks.push('FAIL: RTT must be positive');
            physicsViolations++;
          } else {
            result.checks.push('PASS: RTT positive');
          }

          // Check 2: Claimed distance must equal calculateMinDistance(rtt) within precision
          if (zone.rttMs > 0) {
            const expectedMinDist = calculateMinDistance(zone.rttMs, 'fiber');
            const tolerance = zone.precisionKm || 50; // precision from time source
            if (Math.abs(zone.minDistanceKm - expectedMinDist) > tolerance) {
              result.valid = false;
              result.checks.push(
                `FAIL: Distance ${zone.minDistanceKm.toFixed(1)}km inconsistent with RTT ${zone.rttMs.toFixed(1)}ms (expected ~${expectedMinDist.toFixed(1)}km)`
              );
              physicsViolations++;
            } else {
              result.checks.push('PASS: Distance consistent with RTT (speed-of-light)');
            }
          }

          // Check 3: Cross-reference with OUR measurements to the same landmark
          const ourMeasurement = ourMeasurements.get(zone.landmarkId);
          if (ourMeasurement) {
            sharedLandmarks++;
            const ourRtt = ourMeasurement.getMinRTT();
            if (ourRtt !== null) {
              // Triangle inequality: |peerRTT - ourRTT| should be <= sum
              // (both should be positive, and wildly different RTTs to the same
              //  landmark are suspicious but not impossible — different continents)
              result.checks.push(
                `INFO: Our RTT to ${zone.landmarkName}: ${ourRtt.toFixed(1)}ms vs peer ${zone.rttMs?.toFixed(1)}ms`
              );
              result.ourRttMs = ourRtt;
            }
          }

          verificationResults.push(result);
        }

        // Compute overall confidence
        const totalZones = peerProof.exclusionZones.length;
        const validZones = verificationResults.filter(r => r.valid).length;
        const confidence = totalZones > 0 ? validZones / totalZones : 0;
        const verified = physicsViolations === 0 && totalZones >= GEO_PROOF_CONFIG.minLandmarks;

        res.json({
          verified,
          nodeId: peerProof.nodeId || nodeId,
          dokoId: peerProof.dokoId,
          validZones,
          totalZones,
          sharedLandmarks,
          physicsViolations,
          confidence,
          timeSource: peerProof.timeSource,
          proofTimestamp: peerProof.timestamp,
          zones: verificationResults,
        });
      } catch (error) {
        res.status(500).json({ verified: false, reason: error.message });
      }
    });

    return new Promise(async (resolve, reject) => {
      const basePort = this.config.network.httpPort;
      // Registry-aware candidates: remembered port first (consumers
      // discovered it last run), then the preferred fallback range.
      // Explicit YAKMESH_HTTP_PORT bypasses the registry (operator wins).
      const candidates = portCandidates('yakmesh-http', basePort, {
        probes: 10,
        envPort: process.env.YAKMESH_HTTP_PORT ? parseInt(process.env.YAKMESH_HTTP_PORT, 10) : null,
      });

      for (let attempt = 0; attempt < candidates.length; attempt++) {
        const port = candidates[attempt];
        try {
          await this._tryHttpBind(app, port);
          this.boundHttpPort = port;
          if (attempt > 0) {
            log.warn(`⚠️  Port ${candidates[0]} was in use, HTTP bound to ${port} instead`);
          }
          log.info(`✓ HTTP server on http://localhost:${port}`);
          if (!rememberPort('yakmesh-http', port)) {
            log.warn('⚠️  Could not record port in ~/.config/yakos/ports.json');
          }
          resolve();
          return;
        } catch (err) {
          if (err.code === 'EADDRINUSE' && attempt < candidates.length - 1) {
            continue;
          }
          reject(err);
          return;
        }
      }
      reject(new Error(`Could not bind HTTP to any candidate port (${candidates.join(', ')})`));
    });
  }

  _tryHttpBind(app, port) {
    return new Promise((resolve, reject) => {
      const server = app.listen(port);
      server.on('listening', () => {
        this.http = server;

        // Handle TCP-level client errors (ECONNRESET, EPIPE, etc.)
        // These occur when clients disconnect abruptly — normal in P2P mesh.
        // Without this handler, they bubble up as uncaught exceptions.
        server.on('clientError', (err, socket) => {
          if (socket.writable) {
            socket.end('HTTP/1.1 400 Bad Request\r\n\r\n');
          }
          socket.destroy();
        });

        resolve();
      });
      server.on('error', reject);
    });
  }

  /**
   * Auto-register with relay peers from YAKMESH_RELAY_PEERS config.
   * Non-blocking — runs after server is up, fire-and-forget like bootstrap.
   */
  _connectToRelayPeers() {
    const relayPeers = this.config.relayPeers || [];
    if (relayPeers.length === 0) return;

    log.info(`RELAY: ${relayPeers.length} relay peer(s) from config — registering in background`);

    // Delay slightly to let identity and mesh fully initialize
    setTimeout(async () => {
      for (const endpoint of relayPeers) {
        if (!endpoint || typeof endpoint !== 'string' || !endpoint.startsWith('http')) {
          log.warn(`RELAY: skipping invalid endpoint: ${endpoint}`);
          continue;
        }

        const candidate = {
          nodeId: `relay-${aguwa.now()}`,
          relayEndpoint: endpoint,
        };

        // The relay is the WAN lifeline — a transient upstream error
        // (502/503/timeout) must not permanently orphan the node. Retry
        // with backoff: 30s, 60s, 120s, then steady-state every 5 min.
        // Loud for the first few attempts, debug-level thereafter.
        let attempt = 0;
        const tryRegister = async () => {
          try {
            await this._registerWithRelay(candidate);
            log.info(`RELAY: ✓ registered with ${endpoint}${attempt ? ` (attempt ${attempt + 1})` : ''}`);
          } catch (err) {
            attempt++;
            const delay = Math.min(300000, 30000 * 2 ** Math.min(attempt - 1, 3));
            (attempt <= 3 ? log.warn : log.debug)(
              `RELAY: ${endpoint} registration failed (attempt ${attempt}) — ${err.message}; retrying in ${delay / 1000}s`);
            setTimeout(tryRegister, delay);
          }
        };
        tryRegister();
      }
    }, 3000);
  }

  /**
   * Get active relay info for gossip propagation.
   * Returns list of relay endpoints this node is registered with,
   * so peers can discover relay paths through HELLO broadcasts.
   */
  _getActiveRelayInfo() {
    const endpoints = [];
    if (this._relayPollers) {
      for (const [nodeId, _interval] of this._relayPollers) {
        // Find the relay endpoint URL for this poller
        // We track candidates when we register — check _relayEndpoints map
        if (this._relayEndpoints?.has(nodeId)) {
          endpoints.push(this._relayEndpoints.get(nodeId));
        }
      }
    }
    return { relayEndpoints: endpoints };
  }

  /**
   * Bootstrap — SEED ONLY mechanism for initial network join.
   *
   * Connection priority (proper flow):
   *   1. DirectWS — known peers from gossip, saved state, inbound connections
   *   2. Bootstrap — initial network discovery when no peers exist
   *   3. Beacon Relays — NAT traversal fallback
   *   4. Crawlers — active network discovery
   *   5. Gossip — passive peer exchange (MANTRA)
   *
   * Bootstrap ONLY activates when we have zero peers. Once connected to the
   * network, we rely on gossip for peer exchange. This prevents duplicate
   * connections and race conditions.
   */
  _connectToBootstrap() {
    // ── Build bootstrap peer list once at startup ──
    if (!this._bootstrapPeers) {
      this._buildBootstrapPeerList();
    }

    if (this._bootstrapPeers.length === 0) {
      log.info('BOOTSTRAP: no remote peers configured');
      return;
    }

    // ── Check if we actually need bootstrap (zero peers) ──
    const currentPeers = this.mesh?.getPeers?.() || [];
    if (currentPeers.length > 0) {
      log.debug(`BOOTSTRAP: skipping — already have ${currentPeers.length} peer(s), using gossip for discovery`);
      return;
    }

    log.info(`BOOTSTRAP: no peers — seeding network from ${this._bootstrapPeers.length} configured peer(s)`);

    // ── Try all bootstrap peers concurrently ──
    this._tryBootstrapConnections();

    // ── Persistent seed retry — a failed first attempt isn't permanent.
    // Peers boot in any order on a LAN; if every seed was unreachable at
    // startup we must keep trying, not wait for a peer:disconnected that
    // can only fire after we've already had peers. Skips while connected —
    // gossip takes over from there. Per-seed 5s backoff lives in
    // _tryBootstrapConnections via lastTry.
    if (!this._bootstrapRetryTimer) {
      this._bootstrapRetryTimer = setInterval(() => {
        const peers = this.mesh?.getPeers?.() || [];
        if (peers.length > 0) return;
        this._tryBootstrapConnections();
      }, 15_000);
      this._bootstrapRetryTimer.unref?.();
    }

    // ── Setup recovery watcher (only runs when we lose all peers) ──
    if (!this._bootstrapRecoverySetup) {
      this._bootstrapRecoverySetup = true;
      this.mesh.on('peer-disconnected', () => {
        // Check if we lost ALL peers — if so, trigger bootstrap
        setTimeout(() => {
          const peers = this.mesh?.getPeers?.() || [];
          if (peers.length === 0) {
            log.info('BOOTSTRAP: lost all peers — re-seeding network');
            this._tryBootstrapConnections();
          }
        }, 2000); // Small delay to allow reconnects
      });
    }
  }

  /**
   * Build the filtered list of bootstrap peers (run once at startup).
   */
  _buildBootstrapPeerList() {
    const localAddrs = new Set(['localhost', '127.0.0.1', '::1', '0.0.0.0']);
    const ifaces = networkInterfaces();
    for (const addrs of Object.values(ifaces)) {
      for (const addr of addrs) localAddrs.add(addr.address);
    }
    const ourWsPort = this.mesh.boundPort || this.config.network.wsPort;

    this._bootstrapPeers = [];
    for (const endpoint of this.config.bootstrap) {
      let url;
      try { url = new URL(endpoint); } catch {
        log.warn(`BOOTSTRAP: invalid endpoint: ${endpoint}`);
        continue;
      }
      const epPort = parseInt(url.port, 10);
      if (epPort === ourWsPort && localAddrs.has(url.hostname)) {
        log.debug(`BOOTSTRAP: skipping self: ${endpoint}`);
        continue;
      }
      this._bootstrapPeers.push({
        endpoint,
        failures: 0,
        lastTry: 0,
      });
    }

    if (this._bootstrapPeers.length > 0) {
      log.info(`BOOTSTRAP: ${this._bootstrapPeers.length} seed peer(s) configured`);
    }
  }

  /**
   * Attempt to connect to bootstrap peers for initial network seeding.
   * Only called when we have zero peers (not as a maintenance loop).
   */
  _tryBootstrapConnections() {
    if (!this._bootstrapPeers) return;

    // Double-check we still need to seed (another peer might have connected)
    const currentPeers = this.mesh?.getPeers?.() || [];
    if (currentPeers.length > 0) {
      log.debug('BOOTSTRAP: peer connected during seeding, stopping');
      return;
    }

    for (const peer of this._bootstrapPeers) {
      // Simple backoff: 5s minimum between attempts to same peer
      if (aguwa.now() - peer.lastTry < 5000) continue;
      peer.lastTry = aguwa.now();

      // Fire-and-forget with 5s timeout
      this._connectWithTimeout(peer.endpoint, 5_000)
        .then(() => {
          log.info(`BOOTSTRAP: ✓ seeded from ${peer.endpoint}`);
          peer.failures = 0;
        })
        .catch(() => {
          peer.failures++;
          log.debug(`BOOTSTRAP: ${peer.endpoint} unreachable (attempt ${peer.failures})`);
        });
    }
  }

  /**
   * Connect to a peer with an explicit timeout.
   * Rejects if the connection hasn't completed within `ms` milliseconds,
   * instead of waiting for the OS TCP timeout (21-30s on Windows).
   */
  _connectWithTimeout(endpoint, ms) {
    return new Promise((resolve, reject) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          reject(new Error(`timeout after ${ms}ms`));
        }
      }, ms);

      this.mesh.connect(endpoint)
        .then((result) => {
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            resolve(result);
          }
        })
        .catch((err) => {
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            reject(err);
          }
        });
    });
  }

  /**
   * SHERPA Auto-Connect: Automatically connect to peers discovered via beacon crawling.
   * 
   * This is the missing link that makes SHERPA a complete discovery+connection system.
   * When crawl-complete fires, we check discovered peers for wsEndpoints we're not
   * already connected to, and initiate OUTBOUND WebSocket connections.
   * 
   * This solves the firewall problem: nodes that can't receive inbound connections
   * (e.g., behind shared hosting firewalls) discover peers via HTTP beacons (port 443)
   * and OUTBOUND connect to them. WebSocket is bidirectional once established.
   */
  async _sherpaAutoConnect() {
    if (!this.sherpa || !this.mesh) return;

    const candidates = this.sherpa.getConnectionCandidates(10);
    const currentPeers = new Set(this.mesh.getPeers().map(p => p.nodeId));
    const selfNodeId = this.identity.identity.nodeId;

    for (const candidate of candidates) {
      // Skip self and already-connected peers
      if (candidate.nodeId === selfNodeId) continue;
      if (currentPeers.has(candidate.nodeId)) continue;

      // Try WebSocket first (preferred — full duplex)
      // Pass nodeId for MITM detection in WELCOME handler
      // Skip loopback beacons — they resolve to our own listener, not the advertiser's.
      const candHost = MeshNetwork._endpointHost?.(candidate.wsEndpoint);
      if (candidate.wsEndpoint && !(candHost && MeshNetwork._isLoopbackHost?.(candHost))) {
        try {
          log.info(`SHERPA auto-connect WS → ${candidate.wsEndpoint} (${peerTag(candidate.nodeId)})`);
          await this.mesh.connect(candidate.wsEndpoint, candidate.nodeId);
          this.sherpa.markConnected(candidate.nodeId);
          log.info(`SHERPA auto-connect ✓ ${peerTag(candidate.nodeId)} via WS`);
          continue;  // Success — no need for relay fallback
        } catch (e) {
          log.debug(`SHERPA WS failed: ${candidate.wsEndpoint} — ${e.message}`);
        }
      }

      // Fall back to HTTP relay (half-duplex, firewall traversal)
      if (candidate.relayEndpoint) {
        try {
          log.info(`SHERPA relay register → ${candidate.relayEndpoint} (${peerTag(candidate.nodeId)})`);
          await this._registerWithRelay(candidate);
          log.info(`SHERPA relay registered ✓ ${peerTag(candidate.nodeId)}`);
        } catch (e) {
          this.sherpa.markDisconnected(candidate.nodeId);
          log.debug(`SHERPA relay failed: ${candidate.relayEndpoint} — ${e.message}`);
        }
      } else {
        // Neither WS nor relay available
        this.sherpa.markDisconnected(candidate.nodeId);
      }
    }
  }

  /**
   * Register with a peer's HTTP relay endpoint for store-and-forward messaging.
   * Starts periodic polling to pull inbound messages.
   */
  async _registerWithRelay(candidate) {
    const relayUrl = candidate.relayEndpoint;
    const relayPath = (() => { try { const u = new URL(relayUrl); return u.pathname; } catch { return '/mesh/relay.php'; } })();
    const selfNodeId = this.identity.identity.nodeId;

    // Probe for sealed-mailbox capability FIRST — bridgeinfo is public
    // (bridge id + pubs only) and lets even the register itself travel sealed.
    let bridgeInfo = null;
    try {
      const bi = await this._mailboxFetch(`${relayPath}?op=bridgeinfo`, { method: 'GET', timeout: 8000 });
      const j = bi?.json;
      // Key material is PINNED (mesh/bridgebox.js) — a hostile node fronting
      // the service vIP could serve a forged bridgeinfo with its own kemPub
      // and MITM all sealed mail. The response only proves capability/liveness;
      // we always seal to the real bridge.
      if (bi?.status === 200 && j?.sealedMailbox && j?.handleMail) {
        bridgeInfo = { nodeId: BRIDGE_NODE_ID, kemPublicKey: BRIDGE_KEM_PUB };
      }
    } catch { /* not a sealed mailbox — legacy path below */ }

    // Register with the relay via same POST /mesh/relay endpoint (action: 'register')
    // This works through the PHP bridge which only proxies POST to /mesh/relay
    // ML-DSA-65 signed registration — relay receiver verifies before accepting
    const regPayload = {
      action: 'register',
      nodeId: selfNodeId,
      networkName: this.genesisNetwork?.networkName,
      publicKey: this.identity.identity.publicKey,
      timestamp: aguwa.now(),
    };
    // Mailbox-relay support: a per-boot ML-KEM-768 keypair so sealed mailboxes
    // can return outbound batches encrypted to us (bridgebox one-shot KEM box).
    // The secret never leaves this node; the pub rides the signed register.
    if (!this._mailboxKem) {
      try {
        this._mailboxKem = await accel.mlKem768Keygen(crypto.randomBytes(64));
        regPayload.kemPublicKey = Buffer.from(this._mailboxKem.publicKey).toString('hex');
      } catch (e) {
        log.debug(`mailbox kem keygen failed (unsealed relay path): ${e.message}`);
      }
    } else {
      regPayload.kemPublicKey = Buffer.from(this._mailboxKem.publicKey).toString('hex');
    }
    const regSignature = this.identity.sign(JSON.stringify({
      action: regPayload.action,
      nodeId: regPayload.nodeId,
      networkName: regPayload.networkName,
      timestamp: regPayload.timestamp,
    }));
    regPayload.signature = regSignature;

    let resp;
    if (bridgeInfo && this._mailboxKem) {
      // Sealed-handle register: the mailbox sees {h, kemPublicKey, sealed}
      // only — handle is wormhole-derived (nodeId‖kemPub‖nonce‖epoch), the
      // identity binding rides inside the box. Fresh nonce per epoch window.
      const epoch = Math.floor(aguwa.tick() / MBOX_EPOCH_S);
      if (!this._mailboxNonce || this._mailboxEpoch !== epoch) {
        this._mailboxNonce = crypto.randomBytes(16).toString('hex');
        this._mailboxEpoch = epoch;
      }
      const ownKemPub = Buffer.from(this._mailboxKem.publicKey).toString('hex');
      const h = mailboxHandle({ nodeId: selfNodeId, kemPublicKey: ownKemPub, nonce: this._mailboxNonce, epoch });
      regPayload.nonce = this._mailboxNonce;
      regPayload.epoch = epoch;
      const sealed = bridgeSeal(bridgeInfo.kemPublicKey, regPayload);
      this._mailboxHandle = h;
      candidate.mailboxHandle = h;
      resp = await this._mailboxFetch(relayPath, {
        method: 'POST',
        body: { h, kemPublicKey: ownKemPub, sealed },
      });
    } else {
      resp = await this._mailboxFetch(relayPath, {
        method: 'POST',
        body: regPayload,
      });
    }

    if (!resp || resp.status !== 200) throw new Error(`Relay register HTTP ${resp?.status}`);

    // Learn the remote node's actual nodeId from the registration response
    const regResult = resp.json || {};
    if (regResult.nodeId && candidate.nodeId.startsWith('relay-')) {
      candidate.nodeId = regResult.nodeId;
    }

    // Sealed-mailbox capability advertisement: the response proves capability
    // only — the kem pub is PINNED (BRIDGE_KEM_PUB) so a MITM'd register
    // response can't substitute an attacker key for the bridge's.
    if (regResult.sealedMailbox) {
      candidate.sealedMailbox = true;
      candidate.bridgeKemPub = BRIDGE_KEM_PUB;
      log.info(`Relay peer ${peerTag(candidate.nodeId)} is a sealed mailbox — batches will be KEM-encrypted`);
    } else {
      candidate.sealedMailbox = false;
      candidate.bridgeKemPub = null;
    }

    // Store remote node's public key for signature verification (gossip, ANNEX)
    // Without this, relay-only peers can't verify each other's rumor signatures
    if (regResult.publicKey && regResult.nodeId) {
      if (!this.mesh._relayPeerKeys) this.mesh._relayPeerKeys = new Map();
      this.mesh._relayPeerKeys.set(regResult.nodeId, regResult.publicKey);
      if (this.sherpa) {
        this.sherpa.registry.upsert({
          nodeId: regResult.nodeId,
          publicKey: regResult.publicKey,
          capabilities: { httpRelay: true },
        });
      }
    }

    // Start polling for inbound messages if not already polling
    if (!this._relayPollers) this._relayPollers = new Map();
    if (!this._relayEndpoints) this._relayEndpoints = new Map();

    if (!this._relayPollers.has(candidate.nodeId)) {
      const pollInterval = setInterval(async () => {
        try {
          await this._pollRelay(candidate);
        } catch (e) {
          log.debug(`Relay poll error ${peerTag(candidate.nodeId)}: ${e.message}`);
        }
      }, 30000);  // Poll every 30 seconds

      this._relayPollers.set(candidate.nodeId, pollInterval);
      this._relayEndpoints.set(candidate.nodeId, relayUrl);
      this.sherpa.markConnected(candidate.nodeId);
      log.warn(`Relay peer ${peerTag(candidate.nodeId)} connected via HTTP polling (30s cadence)`);
      log.warn(`  ⚠ Relay connections have reduced throughput & higher latency vs direct WebSocket`);
      log.warn(`  ⚠ This is a firewall-traversal fallback — useful for emergency mesh connectivity`);
      log.warn(`  ⚠ Gossip propagation, ANNEX encryption, and consensus still function but may lag`);

      // Also do an immediate poll
      await this._pollRelay(candidate);
    }
  }

  /**
   * Poll a relay endpoint for inbound messages.
   */
  async _pollRelay(candidate) {
    const selfNodeId = this.identity.identity.nodeId;
    const relayUrl = candidate.relayEndpoint;

    // Send any queued outbound messages and receive inbound
    const outbound = this._drainRelayOutbox(candidate.nodeId);

    // Sealed mailbox: wrap the whole SIGNED batch in a bridgebox routed by
    // handle — the PHP mailbox sees {h, sealed} only: no nodeId, no pubkey,
    // no readable envelope fields. Inner is the classic signed batch, which
    // the drainer's node verifies after bridgeOpen.
    let postBody;
    if (candidate.sealedMailbox && candidate.bridgeKemPub && candidate.mailboxHandle) {
      try {
        const innerBatch = { messages: outbound, senderNodeId: selfNodeId };
        innerBatch.signature = this.identity.sign(JSON.stringify(innerBatch));
        innerBatch.publicKey = this.identity.identity.publicKey;
        postBody = {
          h: candidate.mailboxHandle,
          sealed: bridgeSeal(candidate.bridgeKemPub, innerBatch),
        };
      } catch (e) {
        log.warn(`bridgebox seal failed for ${peerTag(candidate.nodeId)} — sending unsealed: ${e.message}`);
      }
    }
    if (!postBody) {
      const batchPayload = { messages: outbound, senderNodeId: selfNodeId };
      postBody = {
        ...batchPayload,
        signature: this.identity.sign(JSON.stringify(batchPayload)),
        publicKey: this.identity.identity.publicKey,
      };
    }

    const relayPath = (() => { try { const u = new URL(relayUrl); return u.pathname; } catch { return '/mesh/relay.php'; } })();
    const resp = await this._mailboxFetch(relayPath, {
      method: 'POST',
      body: postBody,
      timeout: 15000,
    });

    if (!resp || resp.status !== 200) throw new Error(`Relay poll HTTP ${resp?.status}`);

    const data = resp.json || {};

    // Learn/refresh remote node's public key from poll response
    // Ensures relay-only peers can verify each other's gossip signatures
    if (data.publicKey && data.nodeId) {
      if (!this.mesh._relayPeerKeys) this.mesh._relayPeerKeys = new Map();
      this.mesh._relayPeerKeys.set(data.nodeId, data.publicKey);
    }

    // Process inbound messages from relay
    if (data.outbound && Array.isArray(data.outbound)) {
      for (let msg of data.outbound) {
        // Sealed outbound: bridgebox blob addressed to our mailbox kem key —
        // unwrap with this node's per-boot secret, then emit the inner batch.
        if (isSealedBox(msg)) {
          try {
            if (!this._mailboxKem) throw new Error('no mailbox kem key (register did not run?)');
            const inner = bridgeOpen(this._mailboxKem.secretKey, msg);
            const innerMsgs = inner?.messages || (Array.isArray(inner) ? inner : []);
            for (const im of innerMsgs) {
              try {
                if (im && im.type) {
                  this.mesh.emit(im.type, im, null, candidate.nodeId);
                  if (im.annex && this.mesh.annex) {
                    this.mesh.annex._handleAnnexMessage(im.annex, candidate.nodeId).catch(err =>
                      log.warn('annex: relay message handling failed', { error: err.message }));
                  }
                }
              } catch (e) { log.debug(`Relay sealed-inner process error: ${e.message}`); }
            }
          } catch (e) {
            log.debug(`Sealed relay outbound open failed: ${e.message}`);
          }
          continue;
        }
        try {
          // Dispatch by msg.type (e.g., 'gossip', 'hello') — not 'message'
          if (msg && msg.type) {
            this.mesh.emit(msg.type, msg, null, candidate.nodeId);
            // Route ANNEX messages arriving via relay
            if (msg.annex && this.mesh.annex) {
              this.mesh.annex._handleAnnexMessage(msg.annex, candidate.nodeId).catch(err =>
                log.warn('annex: relay message handling failed', { error: err.message }));
            }
          }
        } catch (e) {
          log.debug(`Relay message process error: ${e.message}`);
        }
      }
    }
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // HTTP Relay Outbox — Store-and-forward messages for HTTP relay peers
  // ═══════════════════════════════════════════════════════════════════════════

  /**
   * Load the mailbox-bridge identity (lazily) — the drainer's ML-KEM-768
   * secret for opening sealed relay batches. Only drainer nodes set this env;
   * everyone else just can't decrypt mailbox ciphertext (correct).
   * Env: YAKMESH_BRIDGE_IDENTITY = path to JSON {kemSecretKey, ...}
   */
  _loadBridgeIdentity() {
    if (this._bridgeIdentity !== undefined) return this._bridgeIdentity;
    this._bridgeIdentity = null;
    this._bridgeVip = null;
    const p = process.env.YAKMESH_BRIDGE_IDENTITY;
    if (p) {
      try {
        const j = JSON.parse(readFileSync(p, 'utf8'));
        if (j && j.kemSecretKey) {
          this._bridgeIdentity = j;
          log.info(`Bridge identity loaded — sealed-mailbox drainer active (${j.nodeId || 'bridge'})`);
        }
      } catch (e) {
        log.warn(`YAKMESH_BRIDGE_IDENTITY unreadable: ${e.message}`);
      }
    }
    return this._bridgeIdentity;
  }

  /**
   * Queue a message for delivery via HTTP relay to a specific node.
   * Used when no WebSocket connection exists but the peer has registered
   * an HTTP relay endpoint via SHERPA.
   */
  _queueRelayMessage(targetNodeId, message) {
    if (!this._relayOutbox) this._relayOutbox = new Map();

    let queue = this._relayOutbox.get(targetNodeId);
    if (!queue) {
      queue = [];
      this._relayOutbox.set(targetNodeId, queue);
    }

    queue.push({ ...message, _relayTs: aguwa.now() });

    // Cap at 500 messages per peer, evict oldest
    if (queue.length > 500) {
      queue.splice(0, queue.length - 500);
    }
  }

  /**
   * Drain (retrieve and clear) outbox messages for a specific relay peer.
   * Called when the peer polls via GET /mesh/relay/:nodeId or during
   * bi-directional POST /mesh/relay exchange.
   */
  _drainRelayOutbox(targetNodeId) {
    if (!this._relayOutbox) return [];
    const queue = this._relayOutbox.get(targetNodeId);
    if (!queue || queue.length === 0) return [];

    // Drain and return
    const messages = [...queue];
    queue.length = 0;
    return messages;
  }

  async _initAdapter() {
    try {
      // Dynamic import of PeerQuanta integration
      const adapterModule = await import('../adapters/active-adapter.js');
      ActiveAdapter = adapterModule.ActiveAdapter;
      createAdapterEndpoints = adapterModule.createAdapterEndpoints;

      this.adapter = new ActiveAdapter(
        this,
        this.config.peerquanta.phpbbDatabase
      );

      await this.adapter.init();

      // Register PeerQuanta API endpoints on existing HTTP app
      if (this.app && createAdapterEndpoints) {
        createAdapterEndpoints(this.app, this.adapter);
      }

      if (this.config.peerquanta.syncInterval) {
        this.adapter.startSync(this.config.peerquanta.syncInterval);
      }

      log.info('✓ PeerQuanta integration enabled');
    } catch (error) {
      log.error('Failed to initialize PeerQuanta:', { error: error.message });
    }
  }

  /**
   * Initialize Website Adapter for hosting static sites via mesh
   */
  async _initWebsiteAdapter() {
    try {
      const { default: WebsiteAdapter } = await import('../adapters/adapter-website/index.js');

      // Get source directory from config or default
      const sourceDir = this.config.website?.sourceDir || '../website';

      this.websiteAdapter = new WebsiteAdapter(this, {
        sourceDir,
        cacheDir: './data/websites',
        mountPath: '/site',
        yakDomains: true,
      });

      await this.websiteAdapter.init();

      // Register the yakmesh.yak domain if website exists
      if (this.websiteAdapter.manifests.size > 0) {
        const firstManifest = this.websiteAdapter.manifests.values().next().value;
        if (firstManifest && !firstManifest.domain) {
          try {
            await this.websiteAdapter.registerDomain('yakmesh', firstManifest.id);
          } catch (e) {
            // Domain registration optional
          }
        }
      }

      log.info('✓ Website Adapter enabled');
      log.info(`  Site: http://localhost:${this.boundHttpPort}/site/`);
    } catch (error) {
      // Website adapter is optional
      if (error.code !== 'ERR_MODULE_NOT_FOUND') {
        log.warn('⚠️ Website Adapter:', { error: error.message });
      }
    }
  }

  /**
   * Initialize YakAI Adapter — bridges yakai with ComputeScheduler + identity
   * Follows the same pattern as _initWebsiteAdapter.
   */
  async _initYakaiAdapter() {
    try {
      const { YakaiAdapter, createYakaiEndpoints } = await import('../adapters/adapter-yakai/index.js');

      this.yakaiAdapter = new YakaiAdapter(this, {
        yakaiPort: parseInt(process.env.YAKAI_PORT || '3092', 10),
        maxConcurrentInference: parseInt(process.env.YAKAI_MAX_INFERENCE || '4', 10),
      });

      await this.yakaiAdapter.init();

      // Mount yakai bridge endpoints on yakmesh HTTP server
      if (this.app && createYakaiEndpoints) {
        createYakaiEndpoints(this.app, this.yakaiAdapter);
      }

      log.info('✓ YakAI Adapter enabled');
      log.info(`  Bridge: /yakai/capabilities, /yakai/identity, /yakai/sign, /yakai/stats`);
    } catch (error) {
      // YakAI adapter is optional — yakai still works with Gemini API fallback
      if (error.code !== 'ERR_MODULE_NOT_FOUND') {
        log.warn('⚠️ YakAI Adapter:', { error: error.message });
      }
    }
  }

  /**
   * Initialize YAK:// Protocol Handler
   */
  async _initProtocolHandler() {
    try {
      this.protocolHandler = new YakProtocolHandler({
        port: this.boundHttpPort || this.config.network.httpPort,
        nodePath: process.cwd(),
      });

      // Register protocol endpoints on Express app
      createProtocolEndpoints(this.app, this.protocolHandler);

      // Auto-register protocol if configured
      if (this.config.protocol?.autoRegister) {
        await this.protocolHandler.register();
      }

      log.info('✓ YAK:// Protocol handler initialized');
    } catch (error) {
      // Protocol handler is optional
      log.warn('⚠️ YAK:// Protocol:', { error: error.message });
    }
  }
}

// Run if executed directly (works on Windows and Unix)
import { fileURLToPath } from 'url';
const __filename = fileURLToPath(import.meta.url);
const isMainModule = process.argv[1] === __filename ||
  process.argv[1]?.replace(/\\/g, '/') === __filename.replace(/\\/g, '/');
if (isMainModule) {
  const args = process.argv.slice(2);

  // ── CLI: yakmesh identity backup ──
  if (args[0] === 'identity' && args[1] === 'backup') {
    const MachineSeed = (await import('../identity/machine-seed.js')).default;
    const config = await loadConfig();
    const dataDir = config.node?.dataDir || './data';
    const ms = new MachineSeed(dataDir);
    await ms.init();

    const password = args[2] || undefined; // optional password as 3rd arg
    const result = ms.exportMnemonic(password);

    console.log('\n╔═══════════════════════════════════════════════════════════════╗');
    console.log('║          🦬 YAKMESH IDENTITY BACKUP — MNEMONIC              ║');
    console.log('╠═══════════════════════════════════════════════════════════════╣');
    console.log('║ WRITE THESE WORDS ON PAPER. NEVER STORE DIGITALLY.          ║');
    console.log('║ This is the ONLY way to recover your identity.              ║');
    console.log('╚═══════════════════════════════════════════════════════════════╝\n');
    console.log(`Persistent ID: ${ms.getPersistentId()}`);
    if (result.words) {
      console.log(`Words (${result.words.length}):\n`);
      result.words.forEach((w, i) => {
        const num = String(i + 1).padStart(2, ' ');
        process.stdout.write(`  ${num}. ${w.padEnd(16)}`);
        if ((i + 1) % 4 === 0) process.stdout.write('\n');
      });
    }
    if (result.encrypted) {
      console.log(`\nEncrypted backup (password-protected):\n${result.encrypted}`);
      console.log('Recover with: yakmesh identity restore --decrypt <blob> <password>');
    }
    console.log('\n');
    process.exit(0);
  }

  // ── CLI: yakmesh identity verify ──
  if (args[0] === 'identity' && args[1] === 'verify') {
    const MachineSeed = (await import('../identity/machine-seed.js')).default;
    const config = await loadConfig();
    const dataDir = config.node?.dataDir || './data';
    const ms = new MachineSeed(dataDir);
    await ms.init();

    // Read 33 words from remaining args
    const words = args.slice(2);
    if (words.length !== 33) {
      console.error(`\n❌ Expected 33 mnemonic words, got ${words.length}`);
      console.error('Usage: node index.js identity verify word1 word2 ... word33\n');
      process.exit(1);
    }

    const result = ms.verifyMnemonic(words);
    if (result.valid) {
      console.log('\n✅ Mnemonic verification PASSED — words match current identity.\n');
    } else {
      console.error(`\n❌ Mnemonic verification FAILED: ${result.error}\n`);
      process.exit(1);
    }
    process.exit(0);
  }

  // ── CLI: yakmesh identity restore ──
  if (args[0] === 'identity' && args[1] === 'restore') {
    const MachineSeed = (await import('../identity/machine-seed.js')).default;
    const config = await loadConfig();
    const dataDir = config.node?.dataDir || './data';

    const words = args.slice(2);
    if (words.length !== 33) {
      console.error(`\n❌ Expected 33 mnemonic words, got ${words.length}`);
      console.error('Usage: node index.js identity restore word1 word2 ... word33\n');
      process.exit(1);
    }

    try {
      const restored = MachineSeed.importFromMnemonic(words, dataDir);
      console.log('\n✅ Identity restored successfully!');
      console.log(`Persistent ID: ${restored.getPersistentId()}`);
      console.log('Restart the node to use the restored identity.\n');
    } catch (e) {
      console.error(`\n❌ Restore failed: ${e.message}\n`);
      process.exit(1);
    }
    process.exit(0);
  }

  // ── Normal startup ──
  const config = await loadConfig();
  const node = new YakmeshNode(config);

  // Handle shutdown
  process.on('SIGINT', async () => {
    await node.stop();
    process.exit(0);
  });

  await node.start();
}

export default YakmeshNode;





