// Drop-mode tests with made-up data only. Run: npm test

import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash, randomBytes } from 'node:crypto';
import { cleanFileName, startDrop } from '../src/drop.mjs';
import { sendToDrop } from '../src/drop-client.mjs';
import { CHUNK_SIZE } from '../src/crypto.mjs';
import { main } from '../src/cli.mjs';

const PIN = '735188';
const sha = (buf) => createHash('sha256').update(buf).digest('hex');
const tempDirs = [];
after(() => {
  for (const d of tempDirs) fs.rmSync(d, { recursive: true, force: true });
});

function drop(opts = {}) {
  const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'small-pass-drop-'));
  tempDirs.push(outDir);
  let readyResolve;
  const ready = new Promise((r) => (readyResolve = r));
  const result = startDrop({ pin: PIN, host: '127.0.0.1', port: 0, insecureHttp: true, outDir, onReady: readyResolve, ...opts });
  return Promise.race([ready, result]).then((info) => ({ info, result, outDir, base: info.url }));
}

async function pinSession(base, pin = PIN) {
  return fetch(`${base}/pin`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ pin }) });
}

test('a text drop arrives as a file, with its size and hash', async () => {
  const { base, result, outDir } = await drop();
  const text = 'made-up text from a phone, with äö and a 💬 emoji';
  const res = await sendToDrop({ base, pin: PIN, source: new Blob([text]), kind: 'text' });
  assert.equal(res.status, 'received');
  const out = await result;
  assert.equal(out.outcome, 'received');
  assert.equal(out.sha256, sha(Buffer.from(text)));
  assert.equal(fs.readFileSync(out.path, 'utf8'), text);
  assert.equal(path.dirname(out.path), outDir);
  assert.equal(fs.readdirSync(outDir).some((f) => f.endsWith('.part')), false);
});

test('a multi-part file keeps its bytes and gets a cleaned name', async () => {
  const data = randomBytes(CHUNK_SIZE * 2 + 777);
  const { base, result } = await drop();
  await sendToDrop({ base, pin: PIN, source: new Blob([data]), kind: 'file', name: '../../made up:photo?.jpg' });
  const out = await result;
  assert.equal(out.outcome, 'received');
  assert.equal(out.size, data.length);
  assert.equal(out.sha256, sha(data));
  assert.equal(path.basename(out.path), 'made up_photo_.jpg');
  assert.equal(sha(fs.readFileSync(out.path)), sha(data));
});

test('an existing file is never overwritten', async () => {
  const { base, result, outDir } = await drop();
  fs.writeFileSync(path.join(outDir, 'note.txt'), 'keep me');
  await sendToDrop({ base, pin: PIN, source: new Blob(['new']), kind: 'file', name: 'note.txt' });
  const out = await result;
  assert.equal(path.basename(out.path), 'note (1).txt');
  assert.equal(fs.readFileSync(path.join(outDir, 'note.txt'), 'utf8'), 'keep me');
});

test('viewing the page and fetching info use nothing up; wrong PINs lock after five', async () => {
  const { base, result } = await drop();
  assert.equal((await fetch(base, { method: 'HEAD' })).status, 200);
  const page = await fetch(base);
  assert.match(await page.text(), /id="drop-page"/);
  assert.equal((await fetch(`${base}/info`)).status, 200);
  const wrong = await pinSession(base, '000000');
  assert.equal(wrong.status, 403);
  for (let i = 0; i < 4; i++) await pinSession(base, '111111');
  assert.equal((await result).outcome, 'locked');
});

test('the PIN, not the link, starts a session, and the wrong session is refused', async () => {
  const { base, result } = await drop();
  const ok = await pinSession(base);
  const { session } = await ok.json();
  assert.ok(session.length > 20);
  const status = await fetch(`${base}/status`, { headers: { 'x-session': 'not-it' } });
  assert.equal(status.status, 403);
  const good = await fetch(`${base}/status`, { headers: { 'x-session': session } });
  assert.equal(good.status, 200);
  await sendToDrop({ base, pin: PIN, source: new Blob(['done']), kind: 'text' });
  assert.equal((await result).outcome, 'received');
});

test('an out-of-order part gets 409 and nothing is written', async () => {
  const data = randomBytes(CHUNK_SIZE * 2 + 5); // three parts
  const { base, result, outDir } = await drop();
  let refused = null;
  const jumpAhead = async (url, opts) => {
    if (String(url).endsWith('/chunk/0') && refused === null) {
      // Ask for part 2 before part 0: the drop must refuse it.
      const r = await fetch(String(url).replace('/chunk/0', '/chunk/2'), { method: 'POST', headers: opts.headers, body: Buffer.alloc(40) });
      refused = r.status;
    }
    return fetch(url, opts);
  };
  await sendToDrop({ base, pin: PIN, source: new Blob([data]), kind: 'file', name: 'order.bin', fetchImpl: jumpAhead, retryMs: 10 });
  assert.equal(refused, 409);
  const out = await result;
  assert.equal(out.outcome, 'received');
  assert.equal(out.sha256, sha(data));
  assert.equal(fs.readdirSync(outDir).some((f) => f.endsWith('.part')), false);
});

test('an interrupted upload resumes from the last part, and the file is complete', async () => {
  const data = randomBytes(CHUNK_SIZE * 3 + 100); // four parts
  const { base, result } = await drop();
  let failures = 0;
  // Fails the second part twice, as a dropped phone connection would.
  const flaky = async (url, opts) => {
    if (String(url).includes('/chunk/1') && failures < 2) {
      failures++;
      throw new TypeError('network dropped');
    }
    return fetch(url, opts);
  };
  const statuses = [];
  const res = await sendToDrop({
    base, pin: PIN, source: new Blob([data]), kind: 'file', name: 'resume.bin',
    fetchImpl: flaky, retryMs: 10, onStatus: (m) => statuses.push(m),
  });
  assert.equal(res.status, 'received');
  assert.equal(failures, 2);
  assert.ok(statuses.length >= 2, 'the page told the person it was retrying');
  const out = await result;
  assert.equal(out.outcome, 'received');
  assert.equal(out.sha256, sha(data));
  assert.equal(fs.readFileSync(out.path).equals(data), true);
});

test('a drop that is abandoned mid-upload deletes its partial file when it expires', async () => {
  const data = randomBytes(CHUNK_SIZE * 2);
  const { base, result, outDir } = await drop({ ttlMs: 400 });
  const ac = new AbortController();
  // Part 0 goes through; part 1 never does, so the drop waits and then expires.
  const stuckAtOne = async (url, opts) => {
    if (String(url).endsWith('/chunk/1')) throw new TypeError('gone');
    return fetch(url, opts);
  };
  const attempt = sendToDrop({
    base, pin: PIN, source: new Blob([data]), kind: 'file', name: 'partial.bin',
    fetchImpl: stuckAtOne, retryMs: 50, giveUpMs: 60000, signal: ac.signal,
  }).catch(() => {});
  const out = await result;
  ac.abort();
  await attempt;
  assert.equal(out.outcome, 'expired');
  assert.deepEqual(fs.readdirSync(outDir), [], 'no partial or final file is left behind');
});

test('a file larger than the limit is refused by the client before it sends anything', async () => {
  const { base, result } = await drop({ maxBytes: 1000 });
  await assert.rejects(
    sendToDrop({ base, pin: PIN, source: new Blob([randomBytes(2000)]), kind: 'file', name: 'big.bin' }),
    /too large/,
  );
  // The drop is still open; finish it.
  await sendToDrop({ base, pin: PIN, source: new Blob(['ok']), kind: 'text' });
  assert.equal((await result).outcome, 'received');
});

test('partial TLS options are refused in drop mode', async () => {
  const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'small-pass-drop-'));
  tempDirs.push(outDir);
  await assert.rejects(startDrop({ pin: PIN, outDir, tlsCert: '/nonexistent.crt' }), /both --tls-cert and --tls-key/);
  await assert.rejects(startDrop({ pin: PIN, outDir, tlsKey: '/nonexistent.key' }), /both --tls-cert and --tls-key/);
});

test('drop reload-resume works with sessionStorage persistence', async () => {
  const data = randomBytes(CHUNK_SIZE * 2 + 123); // 3 chunks
  const { base, result } = await drop();
  const map = new Map();
  const storage = {
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => map.set(k, String(v)),
    removeItem: (k) => map.delete(k),
  };
  const ac = new AbortController();
  const abortOnChunk1 = async (url, opts) => {
    if (String(url).endsWith('/chunk/1')) {
      ac.abort();
      throw Object.assign(new Error('aborted'), { name: 'AbortError' });
    }
    return fetch(url, opts);
  };
  await assert.rejects(
    sendToDrop({ base, pin: PIN, source: new Blob([data]), kind: 'file', name: 'reload.bin', fetchImpl: abortOnChunk1, storage, signal: ac.signal }),
  );
  // Simulate a page reload: new sendToDrop call with the same storage resumes from chunk 1.
  const sentUrls = [];
  const track = async (url, opts) => {
    sentUrls.push(String(url));
    return fetch(url, opts);
  };
  const res = await sendToDrop({ base, pin: PIN, source: new Blob([data]), kind: 'file', name: 'reload.bin', fetchImpl: track, storage });
  assert.equal(res.status, 'received');
  assert.equal(sentUrls.some((u) => u.endsWith('/chunk/0')), false, 'chunk 0 was not re-uploaded');
  assert.equal(sentUrls.some((u) => u.endsWith('/chunk/1')), true, 'resumed from chunk 1');
  const out = await result;
  assert.equal(out.outcome, 'received');
  assert.equal(out.sha256, sha(data));
  assert.equal(map.size, 0, 'storage cleared after completion');
});

test('tampered drop chunk fails immediately (4xx fatal, not retried for 10 min)', async () => {
  const data = randomBytes(1024);
  const { base, result } = await drop({ ttlMs: 300 });
  const corrupt = async (url, opts) => {
    if (String(url).endsWith('/chunk/0')) {
      const bad = new Uint8Array(opts.body);
      bad[0] ^= 0xff;
      return fetch(url, { ...opts, body: bad });
    }
    return fetch(url, opts);
  };
  const t0 = Date.now();
  await assert.rejects(
    sendToDrop({ base, pin: PIN, source: new Blob([data]), kind: 'file', name: 'bad.bin', fetchImpl: corrupt, retryMs: 5000 }),
    /did not verify/,
  );
  assert.ok(Date.now() - t0 < 2000, 'failed immediately without retrying');
  assert.equal((await result).outcome, 'expired');
});

test('drop page uses absolute app.js path and cleanFileName guards Windows reserved names', async () => {
  assert.equal(cleanFileName('CON.txt'), '_CON.txt');
  assert.equal(cleanFileName('nul'), '_nul');
  const { base, result } = await drop({ ttlMs: 300 });
  const html = await (await fetch(`${base}/`)).text();
  const token = base.split('/').pop();
  assert.ok(html.includes(`src="/d/${token}/app.js"`));
  assert.equal((await result).outcome, 'expired');
});

test('CLI rejects unknown flags and invalid numeric options cleanly', async () => {
  assert.equal(await main(['--not-a-real-flag']), 1);
  assert.equal(await main(['offer', '--human', '--stdin', '--pin-env', 'NO_SUCH_PIN_VAR', '--ttl', '-5']), 1);
  assert.equal(await main(['drop', '--pin-env', 'NO_SUCH_PIN_VAR', '--port', 'notaport']), 1);
});

test('drop handoff exposes publicKey and expectedPublicKey rejects mismatches', async () => {
  const { info, base, result } = await drop();
  assert.equal(typeof info.publicKey, 'string');
  assert.ok(info.publicKey.length > 40);
  await assert.rejects(
    sendToDrop({ base, pin: PIN, expectedPublicKey: 'wrong-key', source: new Blob(['hi']), kind: 'text' }),
    /does not match expected publicKey/,
  );
  const res = await sendToDrop({ base, pin: PIN, expectedPublicKey: info.publicKey, source: new Blob(['hi']), kind: 'text' });
  assert.equal(res.status, 'received');
  assert.equal((await result).outcome, 'received');
});
