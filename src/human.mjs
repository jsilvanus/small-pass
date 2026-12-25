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
import { transferIdOf } from './offer.mjs';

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
  return (path.basename(name || 'download.bin').replace(/[^A-Za-z0-9._-]/g, '_') || 'download.bin').slice(0, 120);
}

function csp(nonce) {
  return `default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`;
}

function htmlPage(title, body, nonce) {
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
<script nonce="${nonce}">
document.querySelectorAll('[data-copy]').forEach(function (b) {
  b.addEventListener('click', async function () {
    var t = document.getElementById(b.getAttribute('data-copy'));
    t.select();
    try { await navigator.clipboard.writeText(t.value); } catch (e) { document.execCommand('copy'); }
    b.textContent = 'Copied';
  });
});
</script></body></html>`;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const parts = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) {
        reject(new Error('body too large'));
        req.destroy();
      } else parts.push(c);
    });
    req.on('end', () => resolve(new URLSearchParams(Buffer.concat(parts).toString('utf8'))));
    req.on('error', reject);
  });
}

/**
 * Starts a human-mode offer.
 *
 * Options: recipientName (label shown on the page), text (Buffer) or filePath, pin (string),
 *   host, port, tlsCert + tlsKey (PEM file paths) or insecureHttp, allow (optional IP list),
 *   ttlMs (default 60 min), log, onReady.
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
    log = () => {},
    onReady = () => {},
  } = opts;

  validatePin(pin);
  if (!tlsCert && !tlsKey && !insecureHttp) {
    throw new Error('human mode needs --tls-cert and --tls-key (or --insecure-http for localhost tests only)');
  }
  if ((text === undefined) === (filePath === undefined)) throw new Error('give exactly one of text or filePath');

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
  const allowSet = new Set(allow.map((ip) => (ip.startsWith('::ffff:') ? ip.slice(7) : ip)));

  let state = 'open'; // open -> unlocked (correct PIN, awaiting press) -> claimed -> done
  let wrongPins = 0;
  let revealNonce = null;
  let settled = false;
  let timer;
  let resolveResult;
  const result = new Promise((r) => (resolveResult = r));

  const serverHandler = async (req, res) => {
    const ip = (req.socket.remoteAddress || '').replace(/^::ffff:/, '');
    if (allowSet.size && !allowSet.has(ip)) {
      log(`refused ${ip}: address not allowed`);
      res.writeHead(403); return res.end('forbidden');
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
      res.writeHead(404); return res.end('not found');
    }
    const given = Buffer.from(parts[1]);
    if (given.length !== tokenBuf.length || !timingSafeEqual(given, tokenBuf)) {
      res.writeHead(404); return res.end('not found');
    }
    const action = parts[2];

    // Viewing the page (also link previews) never uses up the transfer.
    if (req.method === 'HEAD' && !action) return send(200, '', {});
    if (req.method === 'GET' && !action) {
      if (state === 'claimed' || state === 'done') return send(410, htmlPage('Gone', '<p>This link has already been used.</p>', nonce), {});
      return send(200, htmlPage('Secret', pinForm(), nonce), {});
    }

    if (req.method === 'POST' && action === 'pin') {
      if (state !== 'open' && state !== 'unlocked') return send(410, htmlPage('Gone', '<p>This link has already been used.</p>', nonce));
      let form;
      try { form = await readBody(req); } catch { res.writeHead(413); return res.end('too large'); }
      const tryPin = Buffer.from(form.get('pin') || '');
      const ok = tryPin.length === pinBuf.length && timingSafeEqual(tryPin, pinBuf);
      if (!ok) {
        wrongPins++;
        log(`wrong PIN from ${ip} (${wrongPins}/${MAX_WRONG_PIN})`);
        if (wrongPins >= MAX_WRONG_PIN) {
          settle('locked');
          return send(429, htmlPage('Locked', '<p class="err">Too many wrong PINs. This link is locked.</p>', nonce));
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
      if (state !== 'unlocked' || !revealNonce) return send(410, htmlPage('Gone', '<p>This link has already been used.</p>', nonce));
      let form;
      try { form = await readBody(req); } catch { res.writeHead(413); return res.end('too large'); }
      const n = Buffer.from(form.get('nonce') || '');
      const rn = Buffer.from(revealNonce);
      if (n.length !== rn.length || !timingSafeEqual(n, rn)) {
        res.writeHead(403); return res.end('forbidden');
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
          'x-content-type-options': 'nosniff',
        });
        res.end(body, () => settle('delivered'));
        return;
      }
      const shown = htmlPage('Secret', `<h1>Secret</h1><p class="note">Shown once. Copy it now.</p>
<textarea id="secret" readonly>${esc(body.toString('utf8'))}</textarea>
<p><button type="button" data-copy="secret">Copy</button></p>`, nonce);
      res.once('finish', () => settle('delivered'));
      return send(200, shown);
    }

    res.writeHead(404); res.end('not found');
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

  function settle(outcome, extra = {}) {
    if (settled) return;
    settled = true;
    clearTimeout(timer);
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
