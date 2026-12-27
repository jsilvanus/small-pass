// Agent side of drop mode: a one-time page where a person sends text or a file.
// See PLAN.md, "Drop mode". Browser half: src/drop-client.mjs.

import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createDecipheriv, createHash, diffieHellman, createPublicKey, generateKeyPairSync, randomBytes, timingSafeEqual } from 'node:crypto';
import { CHUNK_SIZE, aadFor, deriveKey, nonceFor } from './crypto.mjs';
import { formatUrlHost, normalizeIp, transferIdOf } from './offer.mjs';
import { validatePin } from './human.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const PAGE_HTML = fs.readFileSync(path.join(here, 'drop-page.html'), 'utf8');
const CLIENT_JS = fs.readFileSync(path.join(here, 'drop-client.mjs'));
const MAX_WRONG_PIN = 5;
const IDLE_MS = 10 * 60 * 1000;
const MAX_BODY_EXTRA = 64; // tag and slack on top of one chunk
const WIN_RESERVED = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)/i;

/** A file name safe for any OS: no paths, no odd characters, no Windows reserved names, not too long. */
export function cleanFileName(name) {
  let base = path.basename(String(name || '')).replace(/[^A-Za-z0-9._ -]/g, '_').replace(/^\.+/, '').trim();
  if (!base) return 'download.bin';
  if (WIN_RESERVED.test(base)) base = `_${base}`;
  return base.slice(0, 120);
}

/** Returns a path in dir that does not exist yet: name, name (1), name (2) ... */
export function uniquePath(dir, name) {
  const ext = path.extname(name);
  const stem = name.slice(0, name.length - ext.length);
  let candidate = path.join(dir, name);
  for (let n = 1; fs.existsSync(candidate); n++) candidate = path.join(dir, `${stem} (${n})${ext}`);
  return candidate;
}

/** Moves tmpPath into dir under a unique name without overwriting an existing file (TOCTOU-safe). */
function moveUnique(tmpPath, dir, name) {
  const ext = path.extname(name);
  const stem = name.slice(0, name.length - ext.length);
  for (let n = 0; ; n++) {
    const candidate = path.join(dir, n === 0 ? name : `${stem} (${n})${ext}`);
    try {
      fs.linkSync(tmpPath, candidate);
      fs.unlinkSync(tmpPath);
      return candidate;
    } catch (err) {
      if (err.code === 'EEXIST') continue;
      if (err.code === 'EXDEV' || err.code === 'EPERM' || err.code === 'ENOSYS') {
        const fallback = uniquePath(dir, name);
        fs.renameSync(tmpPath, fallback);
        return fallback;
      }
      throw err;
    }
  }
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const parts = [];
    let size = 0;
    let ended = false;
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) {
        ended = true;
        reject(Object.assign(new Error('body too large'), { status: 413 }));
        req.destroy();
      } else parts.push(c);
    });
    req.on('end', () => {
      ended = true;
      resolve(Buffer.concat(parts));
    });
    req.on('error', (err) => {
      ended = true;
      reject(err);
    });
    req.on('close', () => {
      if (!ended) reject(Object.assign(new Error('client disconnected'), { status: 400 }));
    });
  });
}

/**
 * Starts a drop.
 *   pin, host, port, tlsCert/tlsKey or insecureHttp, outDir (default: cwd),
 *   maxBytes (default 100 MB), allow (optional IP list), ttlMs (default 60 min),
 *   signal (optional AbortSignal), log(line), onReady(info).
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
    signal,
    log = () => {},
    onReady = () => {},
  } = opts;

  validatePin(pin);
  if (Boolean(tlsCert) !== Boolean(tlsKey)) {
    throw new Error('drop needs both --tls-cert and --tls-key');
  }
  if (!tlsCert && !insecureHttp) {
    throw new Error('drop needs --tls-cert and --tls-key (or --insecure-http for localhost tests only)');
  }
  if (!(Number.isFinite(ttlMs) && ttlMs > 0)) throw new Error('ttlMs must be a positive number');
  if (!(Number.isSafeInteger(maxBytes) && maxBytes > 0)) throw new Error('maxBytes must be a positive integer');
  if (!fs.statSync(outDir).isDirectory()) throw new Error('outDir is not a folder');

  const token = randomBytes(32).toString('base64url');
  const tokenBuf = Buffer.from(token);
  const transferId = transferIdOf(token);
  const pinBuf = Buffer.from(pin);
  const allowSet = new Set(allow.map(normalizeIp));

  // Receiver key pair, in memory only.
  const recvPair = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const recvPubB64 = recvPair.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');

  let state = 'open'; // open -> uploading -> received | failed | expired | locked
  let wrongPins = 0;
  let inFlightPin = false;
  let inFlightChunk = false;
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
      up.fd = undefined;
    }
    if (up && up.tmp) fs.rmSync(up.tmp, { force: true });
  }

  const onAbort = () => settle('failed', { error: 'aborted' });

  function settle(outcome, extra = {}) {
    if (settled) return;
    settled = true;
    state = outcome;
    clearTimeout(timer);
    clearInterval(idleTimer);
    if (signal) signal.removeEventListener('abort', onAbort);
    if (outcome !== 'received') cleanupPartial();
    log(`drop ${transferId}: ${outcome}`);
    server.close();
    server.closeIdleConnections?.();
    if (outcome !== 'received') {
      setImmediate(() => server.closeAllConnections?.());
    }
    resolveResult({ outcome, transferId, ...extra });
  }

  function json(res, code, obj, extra = {}) {
    res.writeHead(code, {
      'content-type': 'application/json',
      'cache-control': 'no-store',
      'referrer-policy': 'no-referrer',
      'x-content-type-options': 'nosniff',
      ...extra,
    });
    res.end(JSON.stringify(obj));
  }

  function plain(res, code, text, extra = {}) {
    res.writeHead(code, {
      'content-type': 'text/plain; charset=utf-8',
      'cache-control': 'no-store',
      'referrer-policy': 'no-referrer',
      'x-content-type-options': 'nosniff',
      ...extra,
    });
    res.end(text);
  }

  function htmlPage(res, isHead = false, code = 200) {
    // Use absolute path so both /d/<token> and /d/<token>/ resolve app.js cleanly.
    res.writeHead(code, {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'content-security-policy': "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'",
      'referrer-policy': 'no-referrer',
      'x-content-type-options': 'nosniff',
      'x-robots-tag': 'noindex, nofollow',
    });
    if (isHead) return res.end();
    res.end(PAGE_HTML.replace('src="app.js"', `src="/d/${token}/app.js"`));
  }

  const handler = async (req, res) => {
    try {
      return await route(req, res);
    } catch (err) {
      log(`internal error: ${err.message}`);
      if (!res.headersSent) json(res, 500, { error: 'internal error' }, { connection: 'close' });
    }
  };

  const route = async (req, res) => {
    const ip = normalizeIp(req.socket.remoteAddress);
    if (allowSet.size && !allowSet.has(ip)) {
      log(`refused ${ip}: address not allowed`);
      return plain(res, 403, 'forbidden');
    }
    if (state === 'locked' || settled) {
      return plain(res, 410, 'gone', { connection: 'close' });
    }

    const url = new URL(req.url || '/', 'http://x');
    const parts = url.pathname.split('/').filter(Boolean); // ['d', token, action, arg?]
    if (parts[0] !== 'd' || parts.length < 2 || parts.length > 4) return plain(res, 404, 'not found');
    const given = Buffer.from(parts[1]);
    if (given.length !== tokenBuf.length || !timingSafeEqual(given, tokenBuf)) return plain(res, 404, 'not found');
    const action = parts[2];
    const sessionOk = () => {
      const s = Buffer.from(req.headers['x-session'] || '');
      const want = Buffer.from(session || '');
      return session !== null && s.length === want.length && timingSafeEqual(s, want);
    };

    // Viewing the page or fetching its info uses nothing up.
    if (!action && (req.method === 'GET' || req.method === 'HEAD')) return htmlPage(res, req.method === 'HEAD');
    if (action === 'app.js' && req.method === 'GET') {
      res.writeHead(200, {
        'content-type': 'text/javascript; charset=utf-8',
        'cache-control': 'no-store',
        'referrer-policy': 'no-referrer',
        'x-content-type-options': 'nosniff',
      });
      return res.end(CLIENT_JS);
    }
    if (action === 'info' && req.method === 'GET') {
      return json(res, 200, { publicKey: recvPubB64, chunkSize: CHUNK_SIZE, maxBytes });
    }

    if (action === 'pin' && req.method === 'POST') {
      if (inFlightPin) return json(res, 429, { error: 'try again' });
      inFlightPin = true;
      let form;
      try {
        form = JSON.parse((await readBody(req, 1024)).toString('utf8') || '{}');
      } catch (err) {
        inFlightPin = false;
        return json(res, err.status || 400, { error: 'bad request' });
      }
      inFlightPin = false;
      if (settled || state === 'locked') return json(res, 410, { error: 'gone' }, { connection: 'close' });
      if (!form || typeof form !== 'object') return json(res, 400, { error: 'bad request' });
      const tryPin = Buffer.from(String(form.pin ?? ''));
      const ok = tryPin.length === pinBuf.length && timingSafeEqual(tryPin, pinBuf);
      if (!ok) {
        wrongPins++;
        log(`wrong PIN from ${ip} (${wrongPins}/${MAX_WRONG_PIN})`);
        if (wrongPins >= MAX_WRONG_PIN) {
          json(res, 429, { error: 'Too many wrong PINs. This link is locked.' }, { connection: 'close' });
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
      if (settled || state === 'locked') return json(res, 410, { error: 'gone' }, { connection: 'close' });
      if (!raw) return json(res, 413, { error: 'header too large' });
      let meta;
      try { meta = JSON.parse(raw.toString('utf8')); }
      catch { return json(res, 400, { error: 'bad header' }); }
      if (!meta || typeof meta !== 'object' || meta.v !== 1 || (meta.kind !== 'text' && meta.kind !== 'file')) {
        return json(res, 400, { error: 'bad header' });
      }
      if (!(Number.isSafeInteger(meta.size) && meta.size >= 0 && meta.size <= maxBytes)) {
        return json(res, 413, { error: `too large (max ${maxBytes} bytes)` });
      }
      if (meta.chunkSize !== CHUNK_SIZE) return json(res, 400, { error: 'wrong chunk size' });
      if (typeof meta.epk !== 'string' || typeof meta.salt !== 'string' || typeof meta.nonce !== 'string') {
        return json(res, 400, { error: 'bad key material' });
      }
      const salt = Buffer.from(meta.salt, 'base64');
      const baseNonce = Buffer.from(meta.nonce, 'base64');
      if (salt.length !== 32 || baseNonce.length !== 12) {
        return json(res, 400, { error: 'bad key material' });
      }
      if (up) {
        if (up.headerB64 !== raw.toString('base64')) return json(res, 409, { error: 'a different upload is already running' });
        return json(res, 200, { nextIndex: up.next, count: up.count });
      }
      // Key agreement: ECDH(receiver private key, sender ephemeral) -> HKDF -> AES-GCM key.
      let key;
      try {
        const senderPub = createPublicKey({ key: Buffer.from(meta.epk, 'base64'), format: 'der', type: 'spki' });
        const shared = diffieHellman({ privateKey: recvPair.privateKey, publicKey: senderPub });
        key = deriveKey(shared, salt);
      } catch {
        return json(res, 400, { error: 'bad key material' });
      }
      const count = Math.max(1, Math.ceil(meta.size / CHUNK_SIZE));
      const finalName = meta.kind === 'text' ? `drop-${transferId}.txt` : cleanFileName(meta.name);
      const tmp = path.join(outDir, `.small-pass-${transferId}.part`);
      up = {
        key,
        baseNonce,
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
      if (inFlightChunk) return json(res, 409, { error: 'part already in progress', nextIndex: up.next });
      inFlightChunk = true;
      let body;
      try {
        body = await readBody(req, CHUNK_SIZE + MAX_BODY_EXTRA);
      } catch (err) {
        inFlightChunk = false;
        return json(res, err.status || 400, { error: 'part too large' });
      }
      inFlightChunk = false;
      if (settled || !up || up.fd === undefined) return json(res, 410, { error: 'gone' }, { connection: 'close' });
      if (i < up.next) return json(res, 200, { nextIndex: up.next, skipped: true });
      if (i > up.next) return json(res, 409, { error: 'out of order', nextIndex: up.next });
      if (body.length < 16) return json(res, 400, { error: 'part did not verify' });
      const isLast = i === up.count - 1;
      let plainBuf;
      try {
        const tagStart = body.length - 16;
        const decipher = createDecipheriv('aes-256-gcm', up.key, nonceFor(up.baseNonce, i));
        decipher.setAAD(aadFor(up.header, i, isLast));
        decipher.setAuthTag(body.subarray(tagStart));
        plainBuf = Buffer.concat([decipher.update(body.subarray(0, tagStart)), decipher.final()]);
      } catch {
        return json(res, 400, { error: 'part did not verify' });
      }
      if (up.written + plainBuf.length > up.size) return json(res, 400, { error: 'more data than declared' });
      fs.writeSync(up.fd, plainBuf);
      up.hash.update(plainBuf);
      up.written += plainBuf.length;
      up.next = i + 1;
      lastActivity = Date.now();
      if (!isLast) return json(res, 200, { nextIndex: up.next });

      // Last part: check the total and deliver.
      fs.closeSync(up.fd);
      up.fd = undefined;
      if (up.written !== up.size) {
        json(res, 400, { error: 'size mismatch' }, { connection: 'close' });
        settle('failed', { error: 'size mismatch' });
        return;
      }
      const sha256 = up.hash.digest('hex');
      const finalPath = moveUnique(up.tmp, outDir, up.finalName);
      state = 'received';
      json(res, 200, { status: 'received', size: up.size, sha256 }, { connection: 'close' });
      settle('received', { path: finalPath, size: up.size, sha256 });
      return;
    }

    return plain(res, 404, 'not found');
  };

  const server = tlsCert && tlsKey
    ? https.createServer({ cert: fs.readFileSync(tlsCert), key: fs.readFileSync(tlsKey) }, handler)
    : http.createServer(handler);
  const scheme = server instanceof https.Server ? 'https' : 'http';

  if (signal) {
    if (signal.aborted) {
      return { outcome: 'failed', transferId, error: 'aborted' };
    }
    signal.addEventListener('abort', onAbort, { once: true });
  }

  try {
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(port, host, resolve);
    });
  } catch (err) {
    if (signal) signal.removeEventListener('abort', onAbort);
    throw err;
  }
  const addr = server.address();
  const shownHost = formatUrlHost(host);
  const expiresAt = new Date(Date.now() + ttlMs).toISOString();
  timer = setTimeout(() => settle('expired'), ttlMs);
  idleTimer = setInterval(() => {
    if (up && Date.now() - lastActivity > IDLE_MS) settle('failed', { error: 'idle for 10 minutes' });
  }, 15000);
  onReady({
    kind: 'drop',
    transferId,
    url: `${scheme}://${shownHost}:${addr.port}/d/${token}`,
    publicKey: recvPubB64,
    expiresAt,
    maxBytes,
    allow: [...allowSet],
  });
  return result;
}
