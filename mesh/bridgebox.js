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

// ── Well-known bridge identity (PUBLIC material — pinned, no secrecy) ────────
// The mailbox gateway is fronted by drainer nodes holding the bridge secret.
// Pinning the public keys here means a hostile node fronting the service vIP
// (forged svc announce) CANNOT MITM mailbox traffic with a substituted kem
// key — clients always seal to the real bridge. Availability attacks remain
// possible (a fake gateway can drop/delay); confidentiality does not depend
// on which live node answers.
export const BRIDGE_NODE_ID = 'relay-mailbox-yakmesh-dev';
export const BRIDGE_DSA_PUB = '48f73a7a48d59b5424eda2ee8d6070c44861f857f4f32db984b5954745a66b5be2ef74f26801df669ec415f9fc4faf98c47eab9f57af58d8bfd5a44485f6b7f5feb3316653675ad2fe820765e5a3c38dcefdf7ae55b5c8c5abf7f70e6206c6513e97f23be0b3d1bc2ee318b1f900b9365d17db5bccb0e5cad706f977d73c91a131e2f29af525247f29893ae4793d10c9d32f8e51c836b5874ab502776d79fb3f44477fd6968df44c9ebddc6e80582cf5a7e3a12cadd7f5b44ebf9e5d9cb6b572d5527a01712f5c18e8e7ddffadfd955c9e33b9eb4376a4ad39b0899029381b14c88a68cbe6697b27e49f43dd6cb9385a44ea9a8882f0baa467e8c36b24ef3979673e2fa9c91afa5e6233223f3b0de7ab917f0d874438e8c9e25482676abf1cd9e58c6643d4e3d1ff76718c42e09501ec1d2e7d96e182e2fe5139c23e99e8bc4eb54ceef9bf4f9463a14686c428d16d7a7e5c654fafc5cb1c29109f71e1c53dfdf5a831843d86a2b10d79fd088866549046cd7e3f41127649c01f2688eb8d12ec0be02434cf39d65e4e915d59aaca20becbdb84197ab9b07c2030eceb06a576bd2304b18efcec8e056128c5fa9228fd21f2b616a4daa4a9981ca12f57210f789e38cebe6238783f59dcb3226773b1e0e5c9072eac0d52d9346095bafced85878df6abfcfce5fe5a5bfb917044e2922115decd8693cfb675f2481f8fb76e3a97d0b106adfe96731eb2921b8999e4b92c719797cafed5b35a230eb04391d1e278c4586cc4fdd83ac5b1c6910a101fb46c5fb14fb3761e98ad7f4b46bee4832f8ba8f52b34273367af4dde5ebb8ac05cd6e2ad72c26e115c93bd41be7ead35f214ec2f4b2c58af612e0d40a16e016719b130fb57cf756f7db02f39f168961ff67761eac05e80825281ab8d1b15467adb88f54fac178a87e348de646bec72eea89f1ca38d5afe079c78d720e02ae1f0f786c1cc0da50649c52458d70b0bdd5abc65ff3d5527777b52d6fa261896de8bf86964117e743aab7e064e289abb7163b168cc1ba83a999e384119a08a1aa2d8175e210f813f2029e9c3c60db2c114955bb3480ae4bac66a59ee881f2365e2c44ce2422db0c8056d7a86b91f76bcb3bb3c35bb71fc197c87afa2bd7ef1c489f77bee86c80168fdb93bb7c6e8468fa6dca4c81054fdd960a70499efbdb73b6a092efcfdafb84ce8ac952911fa15eb71b60f36df7f7183dbfb99095454fe3809943f214dad407fa2cc47d794a4780c169e6bda6cb331b47393e930c15da3c0b184ba9b45c3a007405d12a24af48b42abd2054a58f048403ce1cd32f19a84cf81aa9c04d0fb157f056dc2fd416e50359df3e7fc8b63e98e628e00a022092bd711c595c05cf9c2f530f3f4f69c13e446b10219db737ebc8b95e3821bc392c7f267d2951806dcd4f231d3c17a45afd6202dc67f513d0a632f18e6d4c3539eb1dd3672b7c82f52fda91ea79580ba0c61fe480397428b0c5e64e0cf930b4f6aa9c3f2792769923b5c58fd65fb975f0f479fb1decd3ec5142651ad77f82910901feaaac55460398297407e48d3c0a1ccb1f561b974021ca8528023f1f8e9e2a74655bc0a1a9c52a699fd511111f16c1af1e77a2420c91ffb0b50b54d7c13d7a9118f3abc58d3d1fb5ad776adbc2aacf03dceb54f25dc4d214913e4d66e2c81bb901ac8073c69bcc46829b26ef04973b87f11af67888818e63d6b56c2dc7c6e186356b1c73a2014615fe58116d6f121499ec1ab8bdf76936c4f25eb9494446ec56d8935bd86e278536b13516bee26d19ae3898ba66577b40a5b01ca17f3aa820e9c09e8315046cd89dcf87ea235e1f31c315e05b4093a656109d6fc65e849331e404aa993615bff1761b621784ed617c92dddeaf85fe9df22b2f43ae2a8e5c156f7d8b90bfa7f3fba1baf4ef0a228de6202a89f42bc6e66c0e6286b4237aba722960b5b3c92577aae5b6a20685182bf2e9b82ca7ffd6efd6ebec87f40cbc8ad266b0f36a9ef580319616577553db2d39975986cc045d957bc8cf0d6dbf15ef4d8af8c523d25309cf19a2ccbf5ab2c4e5f6ea6a4081219d2b94cca9a274250a74f967378e3e66b6b13e437d253a221516212e8e18c6382c9363e61bc71e6c8dfdacd56311b6d2911d9bdd5dbc260a0cfab8948633169cb55b2de03bfc805480d24dc9b217254189b62004ec187712612dff9a74f3f85e56ee5a17823d3a499d3ec7cb467296138766b98d7f351b3c092d07fcfd2c5348f1a3492b883e3885fe46a43bd39a0b771c79fa60c02853cd8e7e906a719b711d69dcfe0c2bd5547e3aa7b5311105beb108abb5501f6055526440989a95e46959498043963a15b0e8691877a605a91d669e80e11cb8b8964d861680cfd5fd797d5473277f1ece3b9e3fbfc95d88d17c2a64540131e2655626e4de9558b56ff614268c04ec61a75f8e9dc3386029ed7f97e14240602cfcd68c66762b846e7ba370b5b1624520aa81388d89200e815b96ca7390e5b1bb043daac004b82272315ac08f9d9bc4ff11a915b449e74c815a60bfeee9a3be2e354dbe38077f132eb398c99da4a9a3c6cb7fea1c73254c842a8cdd573394f0e29ab8ab6515fdfa7f0d59bebfea37e110d95f06b453325292b281c6d25243870e5eea6ef6fc0abf9b3480495751ce1454d6cf149f5f4fdaae274a707a09db9e378e71365bf0a5e4040841d8b0b66a98faffd9d935ceaa824d197144246e2b297639e1a7c510889a3766735a658';
export const BRIDGE_KEM_PUB = '3a9c6aad70ae96d04c8ab21ea43a47460256a6b44d4f3bc79a237836ecb32224c5b766092187bd1ce87dced70b9840c9f12a49968aa65cdcb5b86426053a20b99914900978fe16adf0d32929890f236b8ab20816bc307c79b5722d52c237a2a5ff113d23d4bfb2283cac39bc7e93247d6c4390e4a28015add29c981f146c00f15d301aafc4c122fb87bb936ac8463961f996cbeff646fdda5394549b6c61943a23ba32f01697a720d0782c094c86fc1b8f3389266845ad1bc0755c0801f7978a3538317a43a6e5755c3332c7c37709d50b259322b7888541d8628a77c9262450353c3188dc61493a824340da4d50199013d69847b3225099ae56d96b69dc4d864441fd554a90550db7166a294178682b04a81083ac8063911b6ff09b802347680a718b5732534c12acb184b42e2c1f58ca4c458069dfc5b1f5ac96e77a4134420e3259070344373caa631ae6ce242c3fbcc5aa75b84963a400a9363c73e8ad0d3241258bce429195189a37e4017104aa299f22418777807cd4b5a8c342449cc6e214587bfa519c6426cc7cc2cc884358277a9513b7f3d1bbb188006cb5bb5f02185cb1a70b2731ed237b6e37619ab9a9363c6794b21f286b0bfae31fc3c09cc226a5f493794e414f7f4583e5b5b0a0626223b63df3bab43f6ba30633b3a63188b98b617bfa4200f1cb56f67d93723a1f7ca5aa558e96ea713db353fb73a1ac00a8d005409ff3cbdc6252e3781c5d27a4d8bb780843c1ee975e6d384fe26a263f5088e2359a171405a313c1cf1588767a69e5b45964635d9a780b29066893119cafcc718c7a83603447541a1075575f1631c1dba7a96c22157ae3cd2d2a8fc49670ad419e7f2b4a0e7210dd796c41ca788c867570d529d670b507898731d4b0b5760844059be4e56bc5bb98b306c2d202cfaac7736a859e0d31980bf1c4f9f30409818db363b3aa223305e845aab18763985fc4bb001b56921b8484e68215da31a552d0494d5a3fdf9728e777c695128460d9a5bcea479884a2a5f720ed6c92f3457be596102f6b7ef74737bfc563d35822d5046982d435b4f343572459e25c58299c9999e5b57893356dda2f415801f5c8b8bdd1cfb9723e148ac29e373494a3a043b29601793c25e33ef0047b3985c6a0130e61424511636ef2253338e79d290926a4059349a0337eb26ffa7818422796b9b59994dba04a268830800bcc31a2f776376b1798b095338a532e60b66a325372bfc816ff05558f09649d2083ec393500ebb5867b532c471ac0656b01a06e7795bd24d5b93bf313ce500e684a429dfccd9f1694712a5b1a975632469a77fc5e65fb9ee4e53169e7984cb38ca61c1ed83bc9da07c9d24a7c1632be34b6c66c16794b9435988890968777eee285cdb487a8a22daf890046d787038b63e9656b958a0fd1fb0154892c7f9584a5e5a7d116b19c08c2b01567e8898e05f5076757833a70555f8795dcc999d112bde7206e2bd01f4a8779ea29687cb59a3bcab4ff851dcda505d9a490fe8b873ca8b737e56aa3e9559aec12c64425661395f522052691bb78557cd1716dcea72fb3eab8d4db6426e4af10a1065ae70101e73e3819957d14883a2406f1e22e5c237f660cad3302c5c1fc42bf819d92b126e8174cadd7b50835531b00165b0d8bc58a633d0f';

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
