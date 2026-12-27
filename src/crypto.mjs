// Encryption for small-pass. Uses only Node's built-in crypto:
// X25519 (ephemeral sender key) + HKDF-SHA256 + AES-256-GCM in chunks.
// See PLAN.md for the wire format and the reasons behind it.

import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
} from 'node:crypto';

export const VERSION = 1;
export const ALG = 'X25519-HKDF-SHA256-AES256GCM-CHUNKED';
export const CHUNK_SIZE = 1024 * 1024;
const TAG_LEN = 16;
const MAX_HEADER = 16 * 1024;
const KDF_INFO = Buffer.from('small-pass v1 file key');

/** Creates a receiver key pair. Both values are base64 DER (SPKI public, PKCS8 private). */
export function generateKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('x25519');
  return {
    publicKey: publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
    privateKey: privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64'),
  };
}

/** Short, stable id for a public key, so both sides can check they use the same one. */
export function keyIdOf(publicKeyB64) {
  return createHash('sha256').update(Buffer.from(publicKeyB64, 'base64')).digest('hex').slice(0, 16);
}

function publicKeyFromB64(b64) {
  return createPublicKey({ key: Buffer.from(b64, 'base64'), format: 'der', type: 'spki' });
}

function privateKeyFromB64(b64) {
  return createPrivateKey({ key: Buffer.from(b64, 'base64'), format: 'der', type: 'pkcs8' });
}

export function deriveKey(sharedSecret, salt) {
  return Buffer.from(hkdfSync('sha256', sharedSecret, salt, KDF_INFO, 32));
}

export function nonceFor(baseNonce, index) {
  const nonce = Buffer.from(baseNonce);
  const ctr = Buffer.alloc(8);
  ctr.writeBigUInt64BE(BigInt(index));
  for (let i = 0; i < 8; i++) nonce[4 + i] ^= ctr[i];
  return nonce;
}

export function aadFor(headerBytes, index, final) {
  const tail = Buffer.alloc(9);
  tail.writeBigUInt64BE(BigInt(index), 0);
  tail[8] = final ? 1 : 0;
  return Buffer.concat([headerBytes, tail]);
}

function sealFrame(plain, index, final, key, baseNonce, headerBytes) {
  const cipher = createCipheriv('aes-256-gcm', key, nonceFor(baseNonce, index));
  cipher.setAAD(aadFor(headerBytes, index, final));
  const ct = Buffer.concat([cipher.update(plain), cipher.final()]);
  const body = Buffer.concat([ct, cipher.getAuthTag()]);
  const head = Buffer.alloc(5);
  head[0] = final ? 1 : 0;
  head.writeUInt32BE(body.length, 1);
  return Buffer.concat([head, body]);
}

/**
 * Sender side. Creates one sealed transfer for a recipient public key.
 * `header` is written first; `frames(source)` takes an async iterable of Buffers
 * and yields encrypted frames. Use each sealer once.
 */
export function createSealer({ recipientPublicKey, name }) {
  const recipient = publicKeyFromB64(recipientPublicKey);
  const ephemeral = generateKeyPairSync('x25519');
  const shared = diffieHellman({ privateKey: ephemeral.privateKey, publicKey: recipient });
  const salt = randomBytes(32);
  const baseNonce = randomBytes(12);
  const key = deriveKey(shared, salt);

  const meta = {
    v: VERSION,
    alg: ALG,
    epk: ephemeral.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
    salt: salt.toString('base64'),
    nonce: baseNonce.toString('base64'),
    chunkSize: CHUNK_SIZE,
    createdAt: new Date().toISOString(),
  };
  if (name) meta.name = String(name);
  const headerBytes = Buffer.from(JSON.stringify(meta));
  const len = Buffer.alloc(4);
  len.writeUInt32BE(headerBytes.length);

  let used = false;

  return {
    header: Buffer.concat([len, headerBytes]),
    async *frames(source) {
      if (used) throw new Error('sealer already used');
      used = true;
      const queue = [];
      let queuedLen = 0;
      let index = 0;
      const take = (n) => {
        const merged = queue.length === 1 ? queue[0] : Buffer.concat(queue, queuedLen);
        const out = merged.subarray(0, n);
        const rest = merged.subarray(n);
        queue.length = 0;
        if (rest.length > 0) queue.push(rest);
        queuedLen = rest.length;
        return out;
      };
      for await (const part of source) {
        const buf = Buffer.isBuffer(part) ? part : Buffer.from(part);
        if (buf.length === 0) continue;
        queue.push(buf);
        queuedLen += buf.length;
        while (queuedLen > CHUNK_SIZE) {
          yield sealFrame(take(CHUNK_SIZE), index++, false, key, baseNonce, headerBytes);
        }
      }
      const tail = queuedLen === 0 ? Buffer.alloc(0) : (queue.length === 1 ? queue[0] : Buffer.concat(queue, queuedLen));
      yield sealFrame(tail, index, true, key, baseNonce, headerBytes);
    },
  };
}

/** Reads exact byte counts from an async iterable of chunks without quadratic copying. */
function makeReader(iterable) {
  const it = iterable[Symbol.asyncIterator]();
  const queue = [];
  let queuedLen = 0;
  let done = false;
  async function fill(n) {
    while (queuedLen < n && !done) {
      const r = await it.next();
      if (r.done) done = true;
      else {
        const chunk = Buffer.isBuffer(r.value) ? r.value : Buffer.from(r.value);
        if (chunk.length > 0) {
          queue.push(chunk);
          queuedLen += chunk.length;
        }
      }
    }
  }
  return {
    async readExact(n) {
      await fill(n);
      if (queuedLen < n) throw new Error('input ended early (truncated transfer)');
      const merged = queue.length === 1 ? queue[0] : Buffer.concat(queue, queuedLen);
      const out = Buffer.from(merged.subarray(0, n));
      const rest = merged.subarray(n);
      queue.length = 0;
      if (rest.length > 0) queue.push(rest);
      queuedLen = rest.length;
      return out;
    },
    async atEnd() {
      await fill(1);
      return queuedLen === 0 && done;
    },
  };
}

/**
 * Receiver side. Decrypts a stream made by createSealer using the receiver's
 * private key. Calls `sink(buffer)` for each plaintext chunk, in order.
 * Throws on any tampering, wrong key, reordering or truncation.
 * Returns { chunks, bytes }.
 */
export async function decryptStream(source, privateKeyB64, sink) {
  const reader = makeReader(source);
  const hlen = (await reader.readExact(4)).readUInt32BE(0);
  if (hlen === 0 || hlen > MAX_HEADER) throw new Error('bad header length');
  const headerBytes = await reader.readExact(hlen);
  const meta = JSON.parse(headerBytes.toString('utf8'));
  if (!meta || typeof meta !== 'object') throw new Error('bad header');
  if (meta.v !== VERSION || meta.alg !== ALG) throw new Error('unsupported transfer format');
  if (!Number.isInteger(meta.chunkSize) || meta.chunkSize <= 0 || meta.chunkSize > CHUNK_SIZE) {
    throw new Error('bad chunk size');
  }
  if (typeof meta.epk !== 'string' || typeof meta.salt !== 'string' || typeof meta.nonce !== 'string') {
    throw new Error('bad header key material');
  }
  const salt = Buffer.from(meta.salt, 'base64');
  const baseNonce = Buffer.from(meta.nonce, 'base64');
  if (salt.length !== 32) throw new Error('bad salt length');
  if (baseNonce.length !== 12) throw new Error('bad nonce length');

  const shared = diffieHellman({
    privateKey: privateKeyFromB64(privateKeyB64),
    publicKey: createPublicKey({ key: Buffer.from(meta.epk, 'base64'), format: 'der', type: 'spki' }),
  });
  const key = deriveKey(shared, salt);

  let index = 0;
  let bytes = 0;
  for (;;) {
    const fh = await reader.readExact(5);
    if (fh[0] !== 0 && fh[0] !== 1) throw new Error('bad final flag');
    const final = fh[0] === 1;
    const bodyLen = fh.readUInt32BE(1);
    if (bodyLen < TAG_LEN || bodyLen > meta.chunkSize + TAG_LEN) throw new Error('bad frame length');
    const body = await reader.readExact(bodyLen);
    const ct = body.subarray(0, bodyLen - TAG_LEN);
    const tag = body.subarray(bodyLen - TAG_LEN);
    const decipher = createDecipheriv('aes-256-gcm', key, nonceFor(baseNonce, index));
    decipher.setAAD(aadFor(headerBytes, index, final));
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(ct), decipher.final()]); // throws if tampered
    await sink(plain);
    bytes += plain.length;
    index++;
    if (final) {
      if (!(await reader.atEnd())) throw new Error('unexpected data after final chunk');
      return { chunks: index, bytes };
    }
  }
}
