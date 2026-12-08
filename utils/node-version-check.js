/**
 * node-version-check — fail loud at the earliest measurable moment.
 *
 * Import FIRST in every entry point (server/index.js, scripts/yakmesh-run.js,
 * cli/index.js): ESM evaluates imports in order, so this runs before any
 * dependency module loads. Without it, Node < 20.19 dies deep inside the
 * dependency tree with cryptic errors — import.meta.dirname undefined
 * (needs 20.11+) or @noble crypto refusing to initialize (needs 20.19+) —
 * the v3.5.30 tester field report on Node 18.19.1. The floor is the
 * honest intersection: what our crypto dependencies require.
 *
 * process.versions.node is the measured runtime, not a guess; the message
 * names exactly what is wrong and what to do — no silent failing, ever.
 */
const REQUIRED = '20.19.0';
const [maj, min, pat] = process.versions.node.split('.').map(Number);
const [rMaj, rMin, rPat] = REQUIRED.split('.').map(Number);
const ok = maj > rMaj || (maj === rMaj && (min > rMin || (min === rMin && pat >= rPat)));
if (!ok) {
  console.error('');
  console.error(`yakmesh requires Node.js >= ${REQUIRED} — this runtime is ${process.versions.node}`);
  console.error('');
  console.error('  Post-quantum cryptography (@noble/post-quantum) requires Node 20.19+,');
  console.error('  and the node runtime itself uses import.meta.dirname (Node 20.11+).');
  console.error('  Upgrade Node.js: https://nodejs.org/ or your platform package manager.');
  console.error('');
  process.exit(1);
}
