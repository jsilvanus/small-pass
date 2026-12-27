// Tests use made-up data only. Run: npm test

import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { createHash, randomBytes } from 'node:crypto';
import { createSealer, decryptStream, generateKeyPair, keyIdOf, CHUNK_SIZE } from '../src/crypto.mjs';
import { startOffer } from '../src/offer.mjs';
import { fetchTransfer } from '../src/fetch.mjs';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'small-pass-test-'));
after(() => fs.rmSync(dir, { recursive: true, force: true }));
const sha = (buf) => createHash('sha256').update(buf).digest('hex');

async function* one(buf) {
  yield buf;
}

/** Starts an offer and resolves once it is listening. */
function offer(opts) {
  let readyResolve;
  const ready = new Promise((r) => (readyResolve = r));
  const result = startOffer({ host: '127.0.0.1', port: 0, allow: ['127.0.0.1'], onReady: readyResolve, ...opts });
  return Promise.race([ready, result]).then((info) => ({ info, result }));
}

test('key ids are stable and the public key is 44 bytes of SPKI DER', () => {
  const pair = generateKeyPair();
  assert.equal(Buffer.from(pair.publicKey, 'base64').length, 44);
  assert.equal(keyIdOf(pair.publicKey), keyIdOf(pair.publicKey));
  assert.match(keyIdOf(pair.publicKey), /^[0-9a-f]{16}$/);
});

test('round trip of a small secret from stdin', async () => {
  const recv = generateKeyPair();
  const secret = 'made-up-secret-value-123';
  const { info, result } = await offer({ recipientPublicKey: recv.publicKey, stdinData: Buffer.from(secret) });
  const out = path.join(dir, 'small.txt');
  const got = await fetchTransfer({ url: info.url, token: info.token, privateKey: recv.privateKey, outPath: out });
  assert.equal(fs.readFileSync(out, 'utf8'), secret);
  assert.equal(got.transferId, info.transferId);
  assert.equal((await result).outcome, 'delivered');
});

test('round trip of a multi-chunk file, byte-exact', async () => {
  const recv = generateKeyPair();
  const data = randomBytes(CHUNK_SIZE * 3 + 12345); // several chunks plus a partial final one
  const src = path.join(dir, 'made-up-large.bin');
  fs.writeFileSync(src, data);
  const { info, result } = await offer({ recipientPublicKey: recv.publicKey, filePath: src });
  const out = path.join(dir, 'made-up-large.out');
  const got = await fetchTransfer({ url: info.url, token: info.token, privateKey: recv.privateKey, outPath: out });
  assert.equal(sha(fs.readFileSync(out)), sha(data));
  assert.equal(got.bytes, data.length);
  assert.equal(got.chunks, 4);
  assert.equal((await result).outcome, 'delivered');
  assert.equal(fs.existsSync(`${out}.part`), false);
});

test('HEAD and wrong tokens do not consume the transfer; a second use fails', async () => {
  const recv = generateKeyPair();
  const { info, result } = await offer({ recipientPublicKey: recv.publicKey, stdinData: Buffer.from('x') });

  const head = await fetch(info.url, { method: 'HEAD' });
  assert.equal(head.status, 405);
  const wrong = await fetch(info.url, { headers: { authorization: 'Bearer nope' } });
  assert.equal(wrong.status, 401);

  const out = path.join(dir, 'after-probes.txt');
  await fetchTransfer({ url: info.url, token: info.token, privateKey: recv.privateKey, outPath: out });
  assert.equal(fs.readFileSync(out, 'utf8'), 'x');
  assert.equal((await result).outcome, 'delivered');

  await assert.rejects(
    fetchTransfer({ url: info.url, token: info.token, privateKey: recv.privateKey, outPath: path.join(dir, 'again.txt') }),
  );
});

test('a disallowed address gets 403 and the offer stays open until it expires', async () => {
  const recv = generateKeyPair();
  const { info, result } = await offer({
    recipientPublicKey: recv.publicKey,
    stdinData: Buffer.from('x'),
    allow: ['10.255.255.1'],
    ttlMs: 400,
  });
  const res = await fetch(info.url, { headers: { authorization: `Bearer ${info.token}` } });
  assert.equal(res.status, 403);
  assert.equal((await result).outcome, 'expired');
});

test('an offer expires when nobody claims it', async () => {
  const recv = generateKeyPair();
  const { info, result } = await offer({ recipientPublicKey: recv.publicKey, stdinData: Buffer.from('x'), ttlMs: 150 });
  assert.equal((await result).outcome, 'expired');
  await assert.rejects(fetch(info.url, { headers: { authorization: `Bearer ${info.token}` } }));
});

test('five bad tokens lock the transfer', async () => {
  const recv = generateKeyPair();
  const { info, result } = await offer({ recipientPublicKey: recv.publicKey, stdinData: Buffer.from('x') });
  for (let i = 0; i < 5; i++) {
    const r = await fetch(info.url, { headers: { authorization: 'Bearer wrong' } });
    assert.equal(r.status, 401);
  }
  assert.equal((await result).outcome, 'locked');
});

test('a tampered ciphertext byte is rejected', async () => {
  const recv = generateKeyPair();
  const sealer = createSealer({ recipientPublicKey: recv.publicKey });
  const frames = [];
  for await (const f of sealer.frames(one(Buffer.from('made-up payload for tamper test')))) frames.push(f);
  const full = Buffer.concat([sealer.header, ...frames]);
  full[full.length - 20] ^= 0x01; // inside the ciphertext
  await assert.rejects(decryptStream(one(full), recv.privateKey, () => {}));
});

test('a truncated stream (missing final chunk) is rejected', async () => {
  const recv = generateKeyPair();
  const sealer = createSealer({ recipientPublicKey: recv.publicKey });
  const frames = [];
  for await (const f of sealer.frames(one(randomBytes(CHUNK_SIZE * 2 + 10)))) frames.push(f);
  assert.equal(frames.length, 3);
  const cut = Buffer.concat([sealer.header, ...frames.slice(0, 2)]);
  await assert.rejects(decryptStream(one(cut), recv.privateKey, () => {}), /truncated/);
});

test('data appended after the final chunk is rejected', async () => {
  const recv = generateKeyPair();
  const sealer = createSealer({ recipientPublicKey: recv.publicKey });
  const frames = [];
  for await (const f of sealer.frames(one(Buffer.from('payload')))) frames.push(f);
  const extra = Buffer.concat([sealer.header, ...frames, Buffer.from([0, 0, 0, 0, 1, 2, 3])]);
  await assert.rejects(decryptStream(one(extra), recv.privateKey, () => {}), /after final/);
});

test('a wrong private key cannot decrypt', async () => {
  const recv = generateKeyPair();
  const other = generateKeyPair();
  const sealer = createSealer({ recipientPublicKey: recv.publicKey });
  const frames = [];
  for await (const f of sealer.frames(one(Buffer.from('made-up payload')))) frames.push(f);
  const full = Buffer.concat([sealer.header, ...frames]);
  await assert.rejects(decryptStream(one(full), other.privateKey, () => {}));
});

test('the public key alone does not reveal the payload', async () => {
  const recv = generateKeyPair();
  const sealer = createSealer({ recipientPublicKey: recv.publicKey });
  const frames = [];
  const marker = 'MADE-UP-PLAINTEXT-MARKER';
  for await (const f of sealer.frames(one(Buffer.from(marker)))) frames.push(f);
  const full = Buffer.concat([sealer.header, ...frames]);
  assert.equal(full.includes(Buffer.from(marker)), false);
});

test('a sealer cannot be reused for a second stream', async () => {
  const recv = generateKeyPair();
  const sealer = createSealer({ recipientPublicKey: recv.publicKey });
  for await (const _ of sealer.frames(one(Buffer.from('first')))) { /* consume */ }
  await assert.rejects(async () => {
    for await (const _ of sealer.frames(one(Buffer.from('second')))) { /* should fail */ }
  }, /already used/);
});

test('a tampered frame final-flag byte (0x00 -> 0x02) is rejected', async () => {
  const recv = generateKeyPair();
  const sealer = createSealer({ recipientPublicKey: recv.publicKey });
  const frames = [];
  for await (const f of sealer.frames(one(randomBytes(CHUNK_SIZE + 10)))) frames.push(f);
  assert.equal(frames.length, 2);
  const tamperedFirst = Buffer.from(frames[0]);
  assert.equal(tamperedFirst[0], 0);
  tamperedFirst[0] = 2;
  const full = Buffer.concat([sealer.header, tamperedFirst, frames[1]]);
  await assert.rejects(decryptStream(one(full), recv.privateKey, () => {}), /bad final flag/);
});

test('a keep-alive connection cannot bypass the 5-bad-token lockout', async () => {
  const recv = generateKeyPair();
  const { info, result } = await offer({ recipientPublicKey: recv.publicKey, stdinData: Buffer.from('secret') });
  const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
  const reqOnce = (token) => new Promise((resolve, reject) => {
    const req = http.get(info.url, { agent, headers: { authorization: `Bearer ${token}` } }, (res) => {
      res.resume();
      res.on('end', () => resolve(res.statusCode));
    });
    req.on('error', reject);
  });
  try {
    for (let i = 0; i < 5; i++) assert.equal(await reqOnce('wrong'), 401);
    assert.equal((await result).outcome, 'locked');
    await assert.rejects(async () => {
      const code = await reqOnce(info.token);
      if (code === 410) throw new Error('rejected with 410');
    });
  } finally {
    agent.destroy();
  }
});

test('fetchTransfer rejects cleanly when output parent directory does not exist', async () => {
  const recv = generateKeyPair();
  const { info, result } = await offer({ recipientPublicKey: recv.publicKey, stdinData: Buffer.from('x') });
  const badOut = path.join(dir, 'no-such-subdir', 'out.bin');
  await assert.rejects(
    fetchTransfer({ url: info.url, token: info.token, privateKey: recv.privateKey, outPath: badOut }),
    /ENOENT/,
  );
  await result;
});
