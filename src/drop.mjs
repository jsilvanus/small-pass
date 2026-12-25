// Agent side of drop mode: a one-time page where a person sends text or a file.
// See PLAN.md, "Drop mode". Browser half: src/drop-client.mjs.

import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createDecipheriv, createHash, diffieHellman, createPublicKey, generateKeyPairSync, randomBytes, timingSafeEqual } from 'node:crypto';
import { CHUNK_SIZE, aadFor, deriveKey, nonceFor } from './crypto.mjs';
import { transferIdOf } from './offer.mjs';
import { validatePin } from './human.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const MAX_WRONG_PIN = 5;
const IDLE_MS = 10 * 60 * 1000;
const MAX_BODY_EXTRA = 64; // tag and slack on top of one chunk

function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
}

/** A file name safe for any OS: no paths, no odd characters, not too long. */
export function cleanFileName(name) {
  const base = path.basename(String(name || '')).replace(/[^A-Za-z0-9._ -]/g, '_').replace(/^\.+/, '').trim();
  return (base || 'download.bin').slice(0, 120);
}

/** Returns a path in dir that does not exist yet: name, name (1), name (2) ... */
export function uniquePath(dir, name) {
  const ext = path.extname(name);
  const stem = name.slice(0, name.length - ext.length);
  let candidate = path.join(dir, name);
  for (let n = 1; fs.existsSync(candidate); n++) candidate = path.join(dir, `${stem} (${n})${ext}`);
  return candidate;
}

function page() {
  return fs.readFileSync(path.join(here, 'drop-page.html'), 'utf8');
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const parts = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) {
        reject(Object.assign(new Error('body too large'), { status: 413 }));
        req.destroy();
      } else parts.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(parts)));
    req.on('error', reject);
  });
}

/**
 * Starts a drop.
 *   pin, host, port, tlsCert/tlsKey or insecureHttp, outDir (default: cwd),
 *   maxBytes (default 100 MB), allow (optional IP list), ttlMs (default 60 min),
 *   log(line), onReady(info).
 * Resolves with { outcome: 'received' | 'failed' | 'expired' | 'locked', transferId, path?, size?, sha256? }.
 */
export async function startDrop(opts) {
  const {
    pin,
    host = '127.0.0.1',
    port = 0,
    tlsCert,
    tlsKey,
    insecureHttp = false,
    outDir = process.cwd(),
    maxBytes = 100 * 1024 * 1024,
    allow = [],
    ttlMs = 60 * 60 * 1000,
    log = () => {},
    onReady = () => {},
  } = opts;

  validatePin(pin);
  if (!tlsCert && !tlsKey && !insecureHttp) {
    throw new Error('drop needs --tls-cert and --tls-key (or --insecure-http for localhost tests only)');
  }
  if (!fs.statSync(outDir).isDirectory()) throw new Error('outDir is not a folder');

  const token = randomBytes(32).toString('base64url');
  const tokenBuf = Buffer.from(token);
  const transferId = transferIdOf(token);
  const pinBuf = Buffer.from(pin);
  const allowSet = new Set(allow.map((ip) => ip.replace(/^::ffff:/, '')));

  // Receiver key pair, in memory only.
  const recvPair = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const recvPubB64 = recvPair.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');

  let state = 'open'; // open -> uploading -> received | failed | expired | locked
  let wrongPins = 0;
  let session = null;
  let up = null; // upload state after init
  let lastActivity = Date.now();
  let settled = false;
  let timer;
  let idleTimer;
  let resolveResult;
  const result = new Promise((r) => (resolveResult = r));

  function cleanupPartial() {
    if (up && up.fd !== undefined) {
      try { fs.closeSync(up.fd); } catch { /* already closed */ }
    }
    if (up && up.tmp) fs.rmSync(up.tmp, { force: true });
  }

  function settle(outcome, extra = {}) {
    if (settled) return;
    settled = true;
    clearTimeout(timer);
    clearInterval(idleTimer);
    if (outcome !== 'received') cleanupPartial();
    log(`drop ${transferId}: ${outcome}`);
    server.close();
    resolveResult({ outcome, transferId, ...extra });
  }

  function json(res, code, obj) {
    res.writeHead(code, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    res.end(JSON.stringify(obj));
  }

  function htmlPage(res, code = 200) {
    // The page sits at /d/<token>, so the script path must carry the token too.
    res.writeHead(code, {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'content-security-policy': "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'",
      'referrer-policy': 'no-referrer',
      'x-content-type-options': 'nosniff',
      'x-robots-tag': 'noindex, nofollow',
    });
    res.end(page().replace('src="app.js"', `src="${token}/app.js"`));
  }

  const handler = async (req, res) => {
    try {
      return await route(req, res);
    } catch (err) {
      log(`internal error: ${err.message}`);
      if (!res.headersSent) json(res, 500, { error: 'internal error' });
    }
  };

  const route = async (req, res) => {
    const ip = (req.socket.remoteAddress || '').replace(/^::ffff:/, '');
    if (allowSet.size && !allowSet.has(ip)) {
      log(`refused ${ip}: address not allowed`);
      res.writeHead(403); return res.end('forbidden');
    }
    if (state === 'locked' || settled) { res.writeHead(410); return res.end('gone'); }

    const url = new URL(req.url || '/', 'http://x');
    const parts = url.pathname.split('/').filter(Boolean); // ['d', token, action, arg?]
    if (parts[0] !== 'd' || parts.length < 2 || parts.length > 4) { res.writeHead(404); return res.end('not found'); }
    const given = Buffer.from(parts[1]);
    if (given.length !== tokenBuf.length || !timingSafeEqual(given, tokenBuf)) { res.writeHead(404); return res.end('not found'); }
    const action = parts[2];
    const sessionOk = () => {
      const s = Buffer.from(req.headers['x-session'] || '');
      const want = Buffer.from(session || '');
      return session !== null && s.length === want.length && timingSafeEqual(s, want);
    };

    // Viewing the page or fetching its info uses nothing up.
    if (!action && (req.method === 'GET' || req.method === 'HEAD')) return htmlPage(res);
    if (action === 'app.js' && req.method === 'GET') {
      res.writeHead(200, { 'content-type': 'text/javascript; charset=utf-8', 'cache-control': 'no-store' });
      return res.end(fs.readFileSync(path.join(here, 'drop-client.mjs')));
    }
    if (action === 'info' && req.method === 'GET') {
      return json(res, 200, { publicKey: recvPubB64, chunkSize: CHUNK_SIZE, maxBytes });
    }

    if (action === 'pin' && req.method === 'POST') {
      let form;
      try { form = JSON.parse((await readBody(req, 1024)).toString('utf8') || '{}'); }
      catch (err) { return json(res, err.status || 400, { error: 'bad request' }); }
      const tryPin = Buffer.from(String(form.pin ?? ''));
      const ok = tryPin.length === pinBuf.length && timingSafeEqual(tryPin, pinBuf);
      if (!ok) {
        wrongPins++;
        log(`wrong PIN from ${ip} (${wrongPins}/${MAX_WRONG_PIN})`);
        if (wrongPins >= MAX_WRONG_PIN) {
          json(res, 429, { error: 'Too many wrong PINs. This link is locked.' });
          return settle('locked');
        }
        return json(res, 403, { error: `Wrong PIN. ${MAX_WRONG_PIN - wrongPins} tries left.` });
      }
      if (state === 'open') state = 'uploading';
      if (!session) session = randomBytes(32).toString('base64url');
      lastActivity = Date.now();
      log(`PIN accepted from ${ip}`);
      return json(res, 200, { session });
    }

    if (action === 'status' && req.method === 'GET') {
      if (!sessionOk()) return json(res, 403, { error: 'no session' });
      return json(res, 200, { nextIndex: up ? up.next : 0, count: up ? up.count : null });
    }

    if (action === 'init' && req.method === 'POST') {
      if (!sessionOk()) return json(res, 403, { error: 'no session' });
      const raw = await readBody(req, 8192).catch(() => null);
      if (!raw) return json(res, 413, { error: 'header too large' });
      let meta;
      try { meta = JSON.parse(raw.toString('utf8')); }
      catch { return json(res, 400, { error: 'bad header' }); }
      if (meta.v !== 1 || (meta.kind !== 'text' && meta.kind !== 'file')) return json(res, 400, { error: 'bad header' });
      if (!(Number.isSafeInteger(meta.size) && meta.size >= 0 && meta.size <= maxBytes)) {
        return json(res, 413, { error: `too large (max ${maxBytes} bytes)` });
      }
      if (meta.chunkSize !== CHUNK_SIZE) return json(res, 400, { error: 'wrong chunk size' });
      if (up) {
        if (up.headerB64 !== raw.toString('base64')) return json(res, 409, { error: 'a different upload is already running' });
        return json(res, 200, { nextIndex: up.next, count: up.count });
      }
      // Key agreement: ECDH(receiver private key, sender ephemeral) -> HKDF -> AES-GCM key.
      let key;
      try {
        const senderPub = createPublicKey({ key: Buffer.from(meta.epk, 'base64'), format: 'der', type: 'spki' });
        const shared = diffieHellman({ privateKey: recvPair.privateKey, publicKey: senderPub });
        key = deriveKey(shared, Buffer.from(meta.salt, 'base64'));
      } catch {
        return json(res, 400, { error: 'bad key material' });
      }
      const count = Math.max(1, Math.ceil(meta.size / CHUNK_SIZE));
      const finalName = meta.kind === 'text' ? `drop-${transferId}.txt` : cleanFileName(meta.name);
      const tmp = path.join(outDir, `.small-pass-${transferId}.part`);
      up = {
        key,
        baseNonce: Buffer.from(meta.nonce, 'base64'),
        header: raw,
        headerB64: raw.toString('base64'),
        size: meta.size,
        kind: meta.kind,
        finalName,
        count,
        next: 0,
        written: 0,
        hash: createHash('sha256'),
        tmp,
        fd: fs.openSync(tmp, 'wx', 0o600),
      };
      state = 'uploading';
      lastActivity = Date.now();
      log(`upload started: ${meta.kind}, ${meta.size} bytes, ${count} parts`);
      return json(res, 200, { nextIndex: 0, count });
    }

    if (action === 'chunk' && req.method === 'POST') {
      if (!sessionOk() || !up) return json(res, 403, { error: 'no session' });
      const i = Number(parts[3]);
      if (!Number.isSafeInteger(i) || i < 0 || i >= up.count) return json(res, 400, { error: 'bad part' });
      if (i < up.next) return json(res, 200, { nextIndex: up.next, skipped: true });
      if (i > up.next) return json(res, 409, { error: 'out of order', nextIndex: up.next });
      let body;
      try { body = await readBody(req, CHUNK_SIZE + MAX_BODY_EXTRA); }
      catch (err) { return json(res, err.status || 400, { error: 'part too large' }); }
      const isLast = i === up.count - 1;
      let plain;
      try {
        const tagStart = body.length - 16;
        const decipher = createDecipheriv('aes-256-gcm', up.key, nonceFor(up.baseNonce, i));
        decipher.setAAD(aadFor(up.header, i, isLast));
        decipher.setAuthTag(body.subarray(tagStart));
        plain = Buffer.concat([decipher.update(body.subarray(0, tagStart)), decipher.final()]);
      } catch {
        return json(res, 400, { error: 'part did not verify' });
      }
      if (up.written + plain.length > up.size) return json(res, 400, { error: 'more data than declared' });
      fs.writeSync(up.fd, plain);
      up.hash.update(plain);
      up.written += plain.length;
      up.next = i + 1;
      lastActivity = Date.now();
      if (!isLast) return json(res, 200, { nextIndex: up.next });

      // Last part: check the total and deliver.
      fs.closeSync(up.fd);
      up.fd = undefined;
      if (up.written !== up.size) {
        settle('failed', { error: 'size mismatch' });
        return json(res, 400, { error: 'size mismatch' });
      }
      const sha256 = up.hash.digest('hex');
      const finalPath = uniquePath(outDir, up.finalName);
      fs.renameSync(up.tmp, finalPath);
      state = 'received';
      json(res, 200, { status: 'received', size: up.size, sha256 });
      settle('received', { path: finalPath, size: up.size, sha256 });
      return;
    }

    res.writeHead(404); res.end('not found');
  };

  const server = tlsCert && tlsKey
    ? https.createServer({ cert: fs.readFileSync(tlsCert), key: fs.readFileSync(tlsKey) }, handler)
    : http.createServer(handler);
  const scheme = server instanceof https.Server ? 'https' : 'http';

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, resolve);
  });
  const addr = server.address();
  const shownHost = host === '0.0.0.0' || host === '::' ? '<this-machine-address>' : host;
  const expiresAt = new Date(Date.now() + ttlMs).toISOString();
  timer = setTimeout(() => settle('expired'), ttlMs);
  idleTimer = setInterval(() => {
    if (up && Date.now() - lastActivity > IDLE_MS) settle('failed', { error: 'idle for 10 minutes' });
  }, 15000);
  onReady({
    kind: 'drop',
    transferId,
    url: `${scheme}://${shownHost}:${addr.port}/d/${token}`,
    expiresAt,
    maxBytes,
    allow: [...allowSet],
  });
  return result;
}
