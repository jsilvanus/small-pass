// One-time HTTP server for the sender side. See PLAN.md.

import fs from 'node:fs';
import http from 'node:http';
import { once } from 'node:events';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { createSealer } from './crypto.mjs';

const MAX_BAD_TOKENS = 5;

export function transferIdOf(token) {
  return createHash('sha256').update(token).digest('hex').slice(0, 12);
}

function normalizeIp(ip = '') {
  return ip.startsWith('::ffff:') ? ip.slice(7) : ip;
}

function send(res, code, text, extraHeaders = {}) {
  res.writeHead(code, { 'content-type': 'text/plain; charset=utf-8', ...extraHeaders });
  res.end(`${text}\n`);
}

/**
 * Starts a one-time offer.
 *
 * Options:
 *   recipientPublicKey  base64 SPKI public key from the receiver's keygen
 *   filePath | stdinData  exactly one of them (stdinData is a Buffer)
 *   name                optional label stored in the (unencrypted) header
 *   host, port          where to listen (port 0 = any free port)
 *   allow               array of client IPs; required unless allowAny is true
 *   allowAny            true to accept any client address (not recommended)
 *   ttlMs               how long to wait for the first claim (default 60 min)
 *   log(line)           status lines; never contains content, keys or the token
 *   onReady(info)       called once listening, with { transferId, url, token, expiresAt }
 *
 * Resolves with { outcome, transferId, ... } where outcome is one of
 * 'delivered' | 'failed' | 'expired' | 'locked'.
 */
export async function startOffer(opts) {
  const {
    recipientPublicKey,
    filePath,
    stdinData,
    name,
    host = '127.0.0.1',
    port = 0,
    allow = [],
    allowAny = false,
    ttlMs = 60 * 60 * 1000,
    log = () => {},
    onReady = () => {},
  } = opts;

  if (!recipientPublicKey) throw new Error('recipientPublicKey is required');
  if ((filePath === undefined) === (stdinData === undefined)) {
    throw new Error('give exactly one of filePath or stdinData');
  }
  if (!allowAny && allow.length === 0) throw new Error('give --allow <ip> (or allowAny explicitly)');

  let source;
  if (filePath !== undefined) {
    const st = await fs.promises.stat(filePath);
    if (!st.isFile()) throw new Error('not a regular file');
    source = fs.createReadStream(filePath, { highWaterMark: 256 * 1024 });
  } else {
    source = [Buffer.from(stdinData)];
  }

  const token = randomBytes(32).toString('base64url');
  const tokenBuf = Buffer.from(token);
  const transferId = transferIdOf(token);
  const sealer = createSealer({ recipientPublicKey, name });
  const allowSet = new Set(allow.map(normalizeIp));

  let state = 'open'; // open -> claimed -> done | failed; open -> expired | locked
  let badTokens = 0;
  let settled = false;
  let timer;
  let resolveResult;
  const result = new Promise((r) => (resolveResult = r));

  const server = http.createServer(async (req, res) => {
    const ip = normalizeIp(req.socket.remoteAddress);
    if (!allowAny && !allowSet.has(ip)) {
      log(`refused ${ip}: address not allowed`);
      return send(res, 403, 'forbidden');
    }
    if (req.url?.split('?')[0] !== '/transfer') return send(res, 404, 'not found');
    if (req.method !== 'GET') {
      // HEAD and other methods never claim the transfer.
      return send(res, 405, 'method not allowed', { allow: 'GET' });
    }

    const auth = req.headers.authorization || '';
    const given = Buffer.from(auth.startsWith('Bearer ') ? auth.slice(7) : '');
    const valid = given.length === tokenBuf.length && timingSafeEqual(given, tokenBuf);
    if (!valid) {
      badTokens++;
      log(`refused ${ip}: bad token (${badTokens}/${MAX_BAD_TOKENS})`);
      if (badTokens >= MAX_BAD_TOKENS && state === 'open') settle('locked');
      return send(res, 401, 'unauthorized');
    }
    if (state !== 'open') return send(res, 410, 'gone');

    state = 'claimed';
    clearTimeout(timer);
    log(`claimed by ${ip} (transfer ${transferId})`);
    res.writeHead(200, {
      'content-type': 'application/octet-stream',
      'cache-control': 'no-store',
    });
    res.on('close', () => {
      if (!res.writableFinished) settle('failed', { error: 'client disconnected' });
    });
    try {
      res.write(sealer.header);
      for await (const frame of sealer.frames(source)) {
        if (!res.write(frame)) await once(res, 'drain');
      }
      res.end();
      await once(res, 'finish');
      settle('delivered');
    } catch (err) {
      settle('failed', { error: err.message });
    }
  });

  function settle(outcome, extra = {}) {
    if (settled) return;
    settled = true;
    state = outcome === 'delivered' ? 'done' : outcome === 'failed' ? 'failed' : state;
    clearTimeout(timer);
    if (typeof source.destroy === 'function') source.destroy();
    log(`transfer ${transferId}: ${outcome}`);
    server.close();
    resolveResult({ outcome, transferId, ...extra });
  }

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, resolve);
  });
  const addr = server.address();
  const shownHost = host === '0.0.0.0' || host === '::' ? '<this-machine-address>' : host;
  const expiresAt = new Date(Date.now() + ttlMs).toISOString();
  timer = setTimeout(() => {
    if (state === 'open') settle('expired');
  }, ttlMs);
  onReady({
    transferId,
    url: `http://${shownHost}:${addr.port}/transfer`,
    token,
    expiresAt,
    allow: [...allowSet],
  });
  return result;
}
