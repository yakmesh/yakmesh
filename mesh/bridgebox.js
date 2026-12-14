/**
 * BRIDGEBOX — one-shot KEM-sealed envelope for the mailbox relay.
 *
 * The yakmesh.dev mailbox is a dumb PHP store on rented hosting: it must never
 * hold readable mesh payloads. Relay batches are sealed here to the bridge
 * identity's ML-KEM-768 public key — only a node holding the bridge secret
 * (the drainer side) can decapsulate and read. The host sees senderNodeId,
 * timing, and an opaque blob — nothing else.
 *
 * One-shot shape (no session state — the mailbox is async store-and-forward,
 * sessions would need state on both ends):
 *   seal:   (kemCt, ss) = ml_kem768.encapsulate(recipientKemPub)
 *           key  = sha3-256(ss || salt || kemCt)     — binds key to this ct
 *           ct   = aes-256-gcm(key, nonce, JSON(payload), aad = kemCt)
 *   blob = { v:1, k:'kem768', kem:kemCt, n:nonce, c:ct, t:authTag }
 *   open:  ss = ml_kem768.decapsulate(kemCt, recipientKemSec) → same key
 *
 * Same construction serves both directions:
 *   client → bridge : sealBatch(bridgeKemPub, {messages})   via _pollRelay
 *   node   → client : sealBatch(peerKemPub,  {messages})   via ?sealTo= drain
 */
import { randomBytes, createCipheriv, createDecipheriv, createHash } from 'crypto';
import { mlKem768Encapsulate, mlKem768Decapsulate } from '../utils/accel.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';

const BOX_VERSION = 1;
const KEM_ALG = 'kem768';
const KEY_SALT = 'yakmesh-bridgebox-v1';
const NONCE_SIZE = 12;
const AUTH_TAG_LEN = 16;
const MAX_PLAINTEXT = 8 * 1024 * 1024; // 8MB — a full 500-msg gossip outbox must fit

function deriveBoxKey(sharedSecret, kemCtBytes) {
  return createHash('sha3-256')
    .update(sharedSecret)
    .update(KEY_SALT)
    .update(kemCtBytes)
    .digest();
}

/**
 * Seal a JSON-serializable payload to a recipient's ML-KEM-768 public key.
 * @param {string|Uint8Array} recipientKemPub — kem768 pubkey (hex or bytes)
 * @param {*} payload — JSON-serializable data (relay batch: {messages:[...]})
 * @returns {object} sealed blob {v,k,kem,n,c,t} — all fields hex strings
 */
export function sealBatch(recipientKemPub, payload) {
  const pkBytes = typeof recipientKemPub === 'string' ? hexToBytes(recipientKemPub) : recipientKemPub;
  const { cipherText, sharedSecret } = mlKem768Encapsulate(pkBytes);

  const key = deriveBoxKey(sharedSecret, cipherText);
  const nonce = randomBytes(NONCE_SIZE);
  const plaintext = JSON.stringify(payload);
  if (plaintext.length > MAX_PLAINTEXT) throw new Error('bridgebox payload too large');

  const cipher = createCipheriv('aes-256-gcm', key, nonce, { authTagLength: AUTH_TAG_LEN });
  cipher.setAAD(cipherText); // bind AEAD to this exact encapsulation
  const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);

  sharedSecret.fill(0); // done with the raw shared secret
  key.fill(0);

  return {
    v: BOX_VERSION,
    k: KEM_ALG,
    kem: bytesToHex(cipherText),
    n: nonce.toString('hex'),
    c: ct.toString('hex'),
    t: cipher.getAuthTag().toString('hex'),
  };
}

/**
 * Open a sealed batch with the recipient's ML-KEM-768 secret key.
 * @param {string|Uint8Array} recipientKemSec — kem768 secret (hex or bytes)
 * @param {object} blob — {v,k,kem,n,c,t} as produced by sealBatch
 * @returns {*} the original payload
 */
export function openBatch(recipientKemSec, blob) {
  if (!blob || typeof blob !== 'object') throw new Error('sealed batch malformed');
  if (blob.v !== BOX_VERSION || blob.k !== KEM_ALG) {
    throw new Error(`unsupported sealed-batch version/kem: v=${blob.v} k=${blob.k}`);
  }
  for (const f of ['kem', 'n', 'c', 't']) {
    if (typeof blob[f] !== 'string' || !/^[0-9a-f]*$/i.test(blob[f])) {
      throw new Error(`sealed batch field ${f} missing or non-hex`);
    }
  }

  const kemCt = hexToBytes(blob.kem);
  const nonce = hexToBytes(blob.n);
  const ct = hexToBytes(blob.c);
  const tag = hexToBytes(blob.t);
  const sk = typeof recipientKemSec === 'string' ? hexToBytes(recipientKemSec) : recipientKemSec;

  const sharedSecret = mlKem768Decapsulate(kemCt, sk);
  const key = deriveBoxKey(sharedSecret, kemCt);

  const decipher = createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: AUTH_TAG_LEN });
  decipher.setAAD(kemCt);
  decipher.setAuthTag(Buffer.from(tag));
  const pt = Buffer.concat([decipher.update(Buffer.from(ct)), decipher.final()]);

  sharedSecret.fill(0);
  key.fill(0);

  return JSON.parse(pt.toString('utf8'));
}

/** True if obj looks like a sealed batch blob. */
export function isSealedBox(obj) {
  return !!(obj && typeof obj === 'object' && obj.v === BOX_VERSION && obj.k === KEM_ALG &&
    typeof obj.kem === 'string' && typeof obj.c === 'string');
}
