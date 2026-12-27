// Human mode: a small page where a person enters a PIN and then presses a button
// to see text (once, with a copy button) or to download a file. See PLAN.md, "Human mode".
//
// Protection, in order:
//  - The link (token in the path) and the PIN travel separately. The PIN is never
//    in the handoff JSON; it comes from a prompt, an env var, or a file.
//  - The page is served over HTTPS (--tls-cert/--tls-key). Plain HTTP is refused unless
//    --insecure-http is given, because a LAN eavesdropper would read the PIN and the secret.
//  - Viewing the link or a preview fetch uses up nothing. Only a correct PIN plus the
//    press of the reveal button, with a one-time nonce from the PIN page, does.
//  - 5 wrong PINs lock the transfer. Nothing about content or PIN is logged.

import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { formatUrlHost, normalizeIp, transferIdOf } from './offer.mjs';

const MAX_WRONG_PIN = 5;
const MAX_FILE_BYTES = 50 * 1024 * 1024;
const MAX_TEXT_BYTES = 1024 * 1024;
const MAX_BODY = 4096;

export function validatePin(pin) {
  if (typeof pin !== 'string' || !/^\d{4,12}$/.test(pin)) {
    throw new Error('PIN must be 4 to 12 digits');
  }
  return pin;
}

function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
}

function safeFileName(name) {
  const cleaned = path.basename(name || 'download.bin')
    .replace(/[^A-Za-z0-9._-]/g, '_')
    .replace(/^\.+/, '');
  return (cleaned || 'download.bin').slice(0, 120);
}

function csp(nonce) {
  return `default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`;
}

function htmlPage(title, body, nonce, includeCopyScript = false) {
  const script = includeCopyScript
    ? `<script nonce="${nonce}">
document.querySelectorAll('[data-copy]').forEach(function (b) {
  b.addEventListener('click', async function () {
    var t = document.getElementById(b.getAttribute('data-copy'));
    t.select();
    try { await navigator.clipboard.writeText(t.value); } catch (e) { document.execCommand('copy'); }
    b.textContent = 'Copied';
  });
});
</script>`
    : '';
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>${esc(title)}</title>
<style>
body{font-family:system-ui,sans-serif;max-width:40rem;margin:2rem auto;padding:0 1rem;line-height:1.5}
input[type=password]{font-size:1.4rem;letter-spacing:.2em;width:12ch;padding:.3rem}
textarea{width:100%;min-height:10rem;font-family:monospace;font-size:1rem}
button{font-size:1rem;padding:.5rem 1rem;margin-top:.5rem}
.err{color:#b00020}.note{color:#555}
</style></head><body>
${body}
${script}</body></html>`;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    let ended = false;
    const parts = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) {
        ended = true;
        reject(new Error('body too large'));
        req.destroy();
      } else parts.push(c);
    });
    req.on('end', () => {
      ended = true;
      resolve(new URLSearchParams(Buffer.concat(parts).toString('utf8')));
    });
    req.on('error', (err) => {
      ended = true;
      reject(err);
    });
    req.on('close', () => {
      if (!ended) reject(new Error('client disconnected'));
    });
  });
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

/**
 * Starts a human-mode offer.
 *
 * Options: name (label shown on the page), text (string or Buffer) or filePath, pin (string),
 *   host, port, tlsCert + tlsKey (PEM file paths) or insecureHttp, allow (optional IP list),
 *   ttlMs (default 60 min), signal (optional AbortSignal), log, onReady.
 * onReady gets { transferId, url, expiresAt, kind }. The PIN is never passed to onReady.
 * Resolves with { outcome, transferId } where outcome is delivered | failed | expired | locked.
 */
export async function startHumanOffer(opts) {
  const {
    text,
    filePath,
    pin,
    name,
    host = '127.0.0.1',
    port = 0,
    tlsCert,
    tlsKey,
    insecureHttp = false,
    allow = [],
    ttlMs = 60 * 60 * 1000,
    signal,
    log = () => {},
    onReady = () => {},
  } = opts;

  validatePin(pin);
  if (Boolean(tlsCert) !== Boolean(tlsKey)) {
    throw new Error('human mode needs both --tls-cert and --tls-key');
  }
  if (!tlsCert && !insecureHttp) {
    throw new Error('human mode needs --tls-cert and --tls-key (or --insecure-http for localhost tests only)');
  }
  if ((text === undefined) === (filePath === undefined)) throw new Error('give exactly one of text or filePath');
  if (!(Number.isFinite(ttlMs) && ttlMs > 0)) throw new Error('ttlMs must be a positive number');

  let kind;
  let body;
  let fileName;
  if (filePath !== undefined) {
    const st = await fs.promises.stat(filePath);
    if (!st.isFile()) throw new Error('not a regular file');
    if (st.size > MAX_FILE_BYTES) throw new Error('human mode files are limited to 50 MB; use agent mode for larger files');
    kind = 'file';
    body = await fs.promises.readFile(filePath);
    fileName = safeFileName(name || path.basename(filePath));
  } else {
    if (Buffer.byteLength(text) > MAX_TEXT_BYTES) throw new Error('text is too large for the page');
    kind = 'text';
    body = Buffer.from(text);
  }

  const token = randomBytes(32).toString('base64url');
  const tokenBuf = Buffer.from(token);
  const transferId = transferIdOf(token);
  const pinBuf = Buffer.from(pin);
  const allowSet = new Set(allow.map(normalizeIp));

  let state = 'open'; // open -> unlocked (correct PIN, awaiting press) -> claimed -> delivered | failed | expired | locked
  let wrongPins = 0;
  let inFlightPin = false;
  let revealNonce = null;
  let settled = false;
  let timer;
  let resolveResult;
  const result = new Promise((r) => (resolveResult = r));

  const route = async (req, res) => {
    const ip = normalizeIp(req.socket.remoteAddress);
    if (allowSet.size && !allowSet.has(ip)) {
      log(`refused ${ip}: address not allowed`);
      return plain(res, 403, 'forbidden');
    }
    const url = new URL(req.url || '/', 'http://x');
    const parts = url.pathname.split('/').filter(Boolean); // ['p', token, action?]
    const nonce = randomBytes(16).toString('base64');
    const send = (code, html, extra = {}) => {
      res.writeHead(code, {
        'content-type': 'text/html; charset=utf-8',
        'cache-control': 'no-store',
        'content-security-policy': csp(nonce),
        'referrer-policy': 'no-referrer',
        'x-content-type-options': 'nosniff',
        ...extra,
      });
      res.end(html);
    };

    if (parts[0] !== 'p' || parts.length < 2 || parts.length > 3) {
      return plain(res, 404, 'not found');
    }
    const given = Buffer.from(parts[1]);
    if (given.length !== tokenBuf.length || !timingSafeEqual(given, tokenBuf)) {
      return plain(res, 404, 'not found');
    }
    if (settled) {
      return send(410, htmlPage('Gone', '<p>This link is no longer available.</p>', nonce), { connection: 'close' });
    }
    const action = parts[2];

    // Viewing the page (also link previews) never uses up the transfer.
    if (req.method === 'HEAD' && !action) return send(200, '', {});
    if (req.method === 'GET' && !action) {
      if (state === 'claimed' || state === 'delivered') {
        return send(410, htmlPage('Gone', '<p>This link has already been used.</p>', nonce), { connection: 'close' });
      }
      return send(200, htmlPage('Secret', pinForm(), nonce), {});
    }

    if (req.method === 'POST' && action === 'pin') {
      if (settled || (state !== 'open' && state !== 'unlocked')) {
        return send(410, htmlPage('Gone', '<p>This link has already been used.</p>', nonce), { connection: 'close' });
      }
      if (inFlightPin) {
        return plain(res, 429, 'try again');
      }
      inFlightPin = true;
      let form;
      try {
        form = await readBody(req);
      } catch {
        inFlightPin = false;
        return plain(res, 413, 'too large');
      }
      inFlightPin = false;
      if (settled || (state !== 'open' && state !== 'unlocked')) {
        return send(410, htmlPage('Gone', '<p>This link is no longer available.</p>', nonce), { connection: 'close' });
      }
      const tryPin = Buffer.from(form.get('pin') || '');
      const ok = tryPin.length === pinBuf.length && timingSafeEqual(tryPin, pinBuf);
      if (!ok) {
        wrongPins++;
        log(`wrong PIN from ${ip} (${wrongPins}/${MAX_WRONG_PIN})`);
        if (wrongPins >= MAX_WRONG_PIN) {
          send(429, htmlPage('Locked', '<p class="err">Too many wrong PINs. This link is locked.</p>', nonce), { connection: 'close' });
          settle('locked');
          return;
        }
        return send(200, htmlPage('Secret', pinForm(`Wrong PIN. ${MAX_WRONG_PIN - wrongPins} tries left.`), nonce));
      }
      state = 'unlocked';
      revealNonce = randomBytes(32).toString('base64url');
      log(`correct PIN from ${ip}; awaiting press`);
      return send(200, htmlPage('Ready', `<h1>Ready</h1><p>Press once. The secret is shown one time only.</p>
<form method="post" action="/p/${esc(token)}/reveal">
<input type="hidden" name="nonce" value="${esc(revealNonce)}">
<button type="submit">Show ${kind === 'file' ? 'download' : 'secret'} (one time)</button></form>`, nonce));
    }

    if (req.method === 'POST' && action === 'reveal') {
      if (settled || state !== 'unlocked' || !revealNonce) {
        return send(410, htmlPage('Gone', '<p>This link has already been used.</p>', nonce), { connection: 'close' });
      }
      let form;
      try { form = await readBody(req); } catch { return plain(res, 413, 'too large'); }
      if (settled || state !== 'unlocked' || !revealNonce) {
        return send(410, htmlPage('Gone', '<p>This link has already been used.</p>', nonce), { connection: 'close' });
      }
      const n = Buffer.from(form.get('nonce') || '');
      const rn = Buffer.from(revealNonce);
      if (n.length !== rn.length || !timingSafeEqual(n, rn)) {
        return plain(res, 403, 'forbidden');
      }
      state = 'claimed';
      revealNonce = null;
      log(`revealed to ${ip} (transfer ${transferId}, ${kind})`);
      res.once('close', () => { if (!res.writableFinished) settle('failed', { error: 'client disconnected' }); });
      if (kind === 'file') {
        res.writeHead(200, {
          'content-type': 'application/octet-stream',
          'content-disposition': `attachment; filename="${fileName}"`,
          'content-length': body.length,
          'cache-control': 'no-store',
          'referrer-policy': 'no-referrer',
          'x-content-type-options': 'nosniff',
          connection: 'close',
        });
        res.end(body, () => settle('delivered'));
        return;
      }
      const shown = htmlPage('Secret', `<h1>Secret</h1><p class="note">Shown once. Copy it now.</p>
<textarea id="secret" readonly>${esc(body.toString('utf8'))}</textarea>
<p><button type="button" data-copy="secret">Copy</button></p>`, nonce, true);
      res.once('finish', () => settle('delivered'));
      return send(200, shown, { connection: 'close' });
    }

    return plain(res, 404, 'not found');
  };

  const serverHandler = async (req, res) => {
    try {
      await route(req, res);
    } catch (err) {
      log(`internal error: ${err.message}`);
      if (!res.headersSent) plain(res, 500, 'internal error', { connection: 'close' });
    }
  };

  function pinForm(message = '') {
    return `<h1>${esc(name || 'Secret for you')}</h1>
<p class="note">Enter the PIN you were given. The PIN is not part of this link.</p>
${message ? `<p class="err">${esc(message)}</p>` : ''}
<form method="post" action="/p/${esc(token)}/pin">
<label>PIN <input type="password" name="pin" inputmode="numeric" autocomplete="off" required></label>
<button type="submit">Continue</button></form>`;
  }

  const server = tlsCert && tlsKey
    ? https.createServer({ cert: fs.readFileSync(tlsCert), key: fs.readFileSync(tlsKey) }, serverHandler)
    : http.createServer(serverHandler);
  const scheme = server instanceof https.Server ? 'https' : 'http';

  const onAbort = () => settle('failed', { error: 'aborted' });

  function settle(outcome, extra = {}) {
    if (settled) return;
    settled = true;
    state = outcome;
    revealNonce = null;
    clearTimeout(timer);
    if (signal) signal.removeEventListener('abort', onAbort);
    log(`transfer ${transferId}: ${outcome}`);
    server.close();
    server.closeIdleConnections?.();
    if (outcome !== 'delivered') {
      setImmediate(() => server.closeAllConnections?.());
    }
    resolveResult({ outcome, transferId, ...extra });
  }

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
  timer = setTimeout(() => {
    if (state === 'open' || state === 'unlocked') settle('expired');
  }, ttlMs);
  onReady({
    kind,
    transferId,
    url: `${scheme}://${shownHost}:${addr.port}/p/${token}`,
    expiresAt,
    allow: [...allowSet],
  });
  return result;
}
