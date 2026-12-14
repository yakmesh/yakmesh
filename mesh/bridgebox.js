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
import { contextSeal, avothHashSealed } from '../utils/dna-spiral.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';

const BOX_VERSION = 1;
const KEM_ALG = 'kem768';
const KEY_SALT = 'yakmesh-bridgebox-v1';
const NONCE_SIZE = 12;
const AUTH_TAG_LEN = 16;
const MAX_PLAINTEXT = 8 * 1024 * 1024; // 8MB — a full 500-msg gossip outbox must fit
const PAD_BUCKET = 4096;               // pad sealed plaintexts to 4KiB buckets — kills size-correlation
export const MBOX_EPOCH_S = 900;       // 15-min handle rotation window

function deriveBoxKey(sharedSecret, kemCtBytes) {
  return createHash('sha3-256')
    .update(sharedSecret)
    .update(KEY_SALT)
    .update(kemCtBytes)
    .digest();
}

/**
 * Mailbox handle — the wormhole-sealed pseudonym the PHP store routes on.
 *
 *   seal   = contextSeal(`yakmesh:mbox:v1:${nodeId}:${epoch}`)   (AVOTH-191)
 *   digest = AVOTH_sealed("YAKMESH|MBOX|v1|"‖nodeId‖kemPub‖nonce‖epoch, seal)
 *   handle = "mbx-" ‖ base3(digest)[..81]   (~128-bit space)
 *
 * The nonce lives ONLY inside the sealed register — the handle is not
 * publicly recomputable, so the host cannot link it to a nodeId by
 * enumerating public identities. The drainer node opens the register,
 * recomputes the handle from the claimed fields, and verifies the binding
 * by recomputation — no lookup table, same injective idiom as the pid.
 * Epoch-floored input rotates the handle every MBOX_EPOCH_S.
 */
export function mailboxHandle({ nodeId, kemPublicKey, nonce, epoch }) {
  const seal = contextSeal(`yakmesh:mbox:v1:${nodeId}:${epoch}`);
  if (!seal) throw new Error('AVOTH substrate unavailable — cannot derive mailbox handle');
  const digest = avothHashSealed(
    Buffer.concat([
      Buffer.from('YAKMESH|MBOX|v1|'),
      Buffer.from(String(nodeId)),
      Buffer.from(String(kemPublicKey)),
      Buffer.from(String(nonce)),
      Buffer.from(String(epoch)),
    ]), seal);
  if (!digest) throw new Error('AVOTH sealed hash failed — cannot derive mailbox handle');
  // first 81 base-3 trits ≈ 128-bit space — plenty for a routing key
  let n = BigInt(`0x${Buffer.from(digest).toString('hex')}`);
  const trits = new Array(81);
  for (let i = 80; i >= 0; i--) {
    const r = Number(n % 3n); n /= 3n;
    trits[i] = r === 2 ? 'T' : String(r);
  }
  return `mbx-${trits.join('')}`;
}

/**
 * Seal a JSON-serializable payload to a recipient's ML-KEM-768 public key.
 * @param {string|Uint8Array} recipientKemPub — kem768 pubkey (hex or bytes)
 * @param {*} payload — JSON-serializable data (relay batch: {messages:[...]})
 * @param {{bucket?:number}} [opts] — pad plaintext to a multiple of bucket bytes
 *   (default PAD_BUCKET) so ciphertext length doesn't leak message count/size.
 *   Pass bucket:0 to disable.
 * @returns {object} sealed blob {v,k,kem,n,c,t} — all fields hex strings
 */
export function sealBatch(recipientKemPub, payload, opts = {}) {
  const pkBytes = typeof recipientKemPub === 'string' ? hexToBytes(recipientKemPub) : recipientKemPub;
  const { cipherText, sharedSecret } = mlKem768Encapsulate(pkBytes);

  const key = deriveBoxKey(sharedSecret, cipherText);
  const nonce = randomBytes(NONCE_SIZE);
  const bucket = opts.bucket === undefined ? PAD_BUCKET : opts.bucket;
  const inner = { ...payload };
  if (bucket > 0) {
    const pt = JSON.stringify(inner);
    const padOverhead = ',"_pad":""'.length; // 9 bytes of key+punctuation
    const padLen = (bucket - ((pt.length + padOverhead) % bucket)) % bucket;
    inner._pad = randomBytes(Math.ceil(padLen * 3 / 4) + 4).toString('base64').slice(0, padLen);
  }
  const plaintext = JSON.stringify(inner);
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
