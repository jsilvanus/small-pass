// Browser side of drop mode. No imports, so the same file runs in a page and in Node tests.
// Uses only globalThis.crypto (WebCrypto). Needs a secure context: HTTPS, or localhost.
// Wire format: see PLAN.md, "Drop mode". Keep in step with src/drop.mjs.

const INFO = 'small-pass v1 file key';
const enc = new TextEncoder();

function b64(bytes) {
  let s = '';
  const u = new Uint8Array(bytes);
  for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]);
  return btoa(s);
}

function unb64(text) {
  const s = atob(text);
  const u = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) u[i] = s.charCodeAt(i);
  return u;
}

function nonceFor(base, index) {
  const n = new Uint8Array(base);
  const view = new DataView(new ArrayBuffer(8));
  view.setBigUint64(0, BigInt(index));
  const ctr = new Uint8Array(view.buffer);
  for (let i = 0; i < 8; i++) n[4 + i] ^= ctr[i];
  return n;
}

function aadFor(header, index, final) {
  const tail = new Uint8Array(9);
  new DataView(tail.buffer).setBigUint64(0, BigInt(index));
  tail[8] = final ? 1 : 0;
  const out = new Uint8Array(header.length + 9);
  out.set(header, 0);
  out.set(tail, header.length);
  return out;
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

/**
 * Sends a text or a file to a drop.
 *   base      the drop URL, e.g. https://host:port/d/<token>
 *   pin       the PIN the person typed
 *   source    a Blob or File (for text, new Blob([text]))
 *   kind      'text' or 'file'
 *   name      file name (ignored for text)
 * Options: fetchImpl, onStatus(msg), onProgress(fraction), retryMs (default 2000),
 *          giveUpMs (default 10 min without progress).
 * Resolves with the server's final JSON: { status: 'received', size, sha256 }.
 */
export async function sendToDrop({ base, pin, source, kind, name = '', fetchImpl = globalThis.fetch, onStatus = () => {}, onProgress = () => {}, retryMs = 2000, giveUpMs = 10 * 60 * 1000 }) {
  const info = await (await fetchImpl(`${base}/info`)).json();
  const chunkSize = info.chunkSize;
  const size = source.size;
  if (size > info.maxBytes) throw new Error('too large for this drop');

  const pinRes = await fetchImpl(`${base}/pin`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ pin }),
  });
  const pinBody = await pinRes.json();
  if (!pinRes.ok) throw new Error(pinBody.error || `PIN rejected (${pinRes.status})`);
  const session = pinBody.session;

  const eph = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const epk = b64(await crypto.subtle.exportKey('spki', eph.publicKey));
  const recv = await crypto.subtle.importKey('spki', unb64(info.publicKey), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: recv }, eph.privateKey, 256);
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const base12 = crypto.getRandomValues(new Uint8Array(12));
  const hkdf = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode(INFO) },
    hkdf,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );

  const header = enc.encode(JSON.stringify({
    v: 1,
    alg: 'X25519-HKDF-SHA256-AES256GCM-CHUNKED',
    kdf: 'ECDH-P256-HKDF-SHA256-AES256GCM-CHUNKED',
    epk,
    salt: b64(salt),
    nonce: b64(base12),
    chunkSize,
    kind,
    name: kind === 'file' ? name : '',
    size,
  }));
  const count = Math.max(1, Math.ceil(size / chunkSize));

  const initRes = await fetchImpl(`${base}/init`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-session': session },
    body: header,
  });
  if (!initRes.ok) throw new Error((await initRes.json()).error || `init failed (${initRes.status})`);
  let { nextIndex } = await initRes.json();

  let lastProgress = Date.now();
  let final = null;
  while (nextIndex < count) {
    const i = nextIndex;
    const plain = await source.slice(i * chunkSize, Math.min(size, (i + 1) * chunkSize)).arrayBuffer();
    const ct = new Uint8Array(await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: nonceFor(base12, i), additionalData: aadFor(header, i, i === count - 1) },
      key,
      plain,
    ));
    try {
      const r = await fetchImpl(`${base}/chunk/${i}`, {
        method: 'POST',
        headers: { 'content-type': 'application/octet-stream', 'x-session': session },
        body: ct,
      });
      if (r.status === 409) {
        nextIndex = (await (await fetchImpl(`${base}/status`, { headers: { 'x-session': session } })).json()).nextIndex;
        continue;
      }
      if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || `chunk ${i} failed (${r.status})`);
      const body = await r.json();
      lastProgress = Date.now();
      onProgress((i + 1) / count);
      if (body.status === 'received') { final = body; nextIndex = count; }
      else nextIndex = body.nextIndex;
    } catch (err) {
      if (err && err.fatal) throw err;
      if (Date.now() - lastProgress > giveUpMs) throw new Error('no progress for 10 minutes; the drop may have expired');
      onStatus(`Connection lost at part ${i + 1} of ${count}. Retrying...`);
      await sleep(retryMs);
      try {
        nextIndex = (await (await fetchImpl(`${base}/status`, { headers: { 'x-session': session } })).json()).nextIndex;
      } catch { /* still offline; retry the loop */ }
    }
  }
  return final || { status: 'received' };
}

// ---- page wiring (runs only in a browser) ----
if (typeof document !== 'undefined' && typeof window !== 'undefined' && document.getElementById('drop-page')) {
  const base = location.pathname.replace(/\/$/, '');
  const $ = (id) => document.getElementById(id);
  const show = (id, on) => { $(id).hidden = !on; };
  $('unlock').addEventListener('click', async () => {
    $('msg').textContent = '';
    $('unlock').disabled = true;
    try {
      const pin = $('pin').value.trim();
      const r = await fetch(`${base}/pin`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ pin }) });
      const body = await r.json();
      if (!r.ok) throw new Error(body.error || 'PIN rejected');
      show('pin-step', false);
      show('send-step', true);
    } catch (err) {
      $('msg').textContent = err.message;
    } finally {
      $('unlock').disabled = false;
    }
  });
  $('send').addEventListener('click', async () => {
    $('msg').textContent = '';
    const file = $('file').files[0];
    const text = $('text').value;
    let source, kind, name;
    if (file) { source = file; kind = 'file'; name = file.name; }
    else if (text.length > 0) { source = new Blob([text], { type: 'text/plain' }); kind = 'text'; name = ''; }
    else { $('msg').textContent = 'Type a text or pick a file first.'; return; }
    $('send').disabled = true;
    try {
      const pin = $('pin').value.trim();
      const res = await sendToDrop({
        base,
        pin,
        source,
        kind,
        name,
        onStatus: (m) => { $('status').textContent = m; },
        onProgress: (f) => { $('bar').value = f; $('status').textContent = `Sending... ${Math.round(f * 100)}%`; },
      });
      show('send-step', false);
      show('done-step', true);
      $('status').textContent = '';
      $('done').textContent = res.status === 'received' ? 'Received. Thank you. You can close this page.' : 'Sent.';
    } catch (err) {
      $('msg').textContent = err.message;
      $('send').disabled = false;
    }
  });
}
