// Human-mode tests with made-up data only. Run: npm test

import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { startHumanOffer } from '../src/human.mjs';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'small-pass-human-'));
after(() => fs.rmSync(dir, { recursive: true, force: true }));
const PIN = '4821';

function offer(opts) {
  let readyResolve;
  const ready = new Promise((r) => (readyResolve = r));
  const result = startHumanOffer({ pin: PIN, host: '127.0.0.1', port: 0, insecureHttp: true, onReady: readyResolve, ...opts });
  return Promise.race([ready, result]).then((info) => ({ info, result }));
}

const body = (form) => new URLSearchParams(form).toString();
const post = (url, form) =>
  fetch(url, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: body(form), redirect: 'manual' });

test('the PIN is not in the handoff info, and viewing the page uses up nothing', async () => {
  const { info, result } = await offer({ text: 'made-up-text-1' });
  assert.equal(JSON.stringify(info).includes(PIN), false);
  assert.match(info.url, /^http:\/\/127\.0\.0\.1:\d+\/p\/[A-Za-z0-9_-]+$/);
  const head = await fetch(info.url, { method: 'HEAD' });
  assert.equal(head.status, 200);
  const page = await fetch(info.url);
  assert.equal(page.status, 200);
  assert.match(await page.text(), /name="pin"/);
  // A preview fetch or a second view still leaves it open. Finish it by locking.
  for (let i = 0; i < 5; i++) await post(`${info.url}/pin`, { pin: '0000' });
  assert.equal((await result).outcome, 'locked');
});

test('a wrong PIN does not reveal, and five wrong PINs lock the transfer', async () => {
  const { info, result } = await offer({ text: 'made-up-text-2' });
  const r1 = await post(`${info.url}/pin`, { pin: '1111' });
  const t1 = await r1.text();
  assert.equal(r1.status, 200);
  assert.equal(t1.includes('made-up-text-2'), false);
  assert.match(t1, /4 tries left/);
  for (let i = 0; i < 4; i++) await post(`${info.url}/pin`, { pin: '2222' });
  assert.equal((await result).outcome, 'locked');
});

test('correct PIN plus a press shows text once; the press needs the one-time nonce', async () => {
  const { info, result } = await offer({ text: 'made-up-text-3 <b>' });
  const ok = await post(`${info.url}/pin`, { pin: PIN });
  const html = await ok.text();
  const m = html.match(/name="nonce" value="([^"]+)"/);
  assert.ok(m, 'press form with nonce');
  assert.equal(html.includes('made-up-text-3'), false, 'secret is not shown before the press');

  const bad = await post(`${info.url}/reveal`, { nonce: 'guess' });
  assert.equal(bad.status, 403);

  const shown = await post(`${info.url}/reveal`, { nonce: m[1] });
  const shownHtml = await shown.text();
  assert.equal(shown.status, 200);
  assert.ok(shownHtml.includes('made-up-text-3 &lt;b&gt;'), 'text is HTML-escaped and shown');
  assert.equal(shown.headers.get('cache-control'), 'no-store');
  assert.equal((await result).outcome, 'delivered');

  await assert.rejects(post(`${info.url}/reveal`, { nonce: m[1] }));
});

test('a file is downloaded after the PIN and press, with a safe file name', async () => {
  const src = path.join(dir, 'made-up file.txt');
  fs.writeFileSync(src, 'made-up-file-contents');
  const { info, result } = await offer({ filePath: src, name: 'made up file.txt' });
  const ok = await post(`${info.url}/pin`, { pin: PIN });
  const nonce = (await ok.text()).match(/name="nonce" value="([^"]+)"/)[1];
  const dl = await post(`${info.url}/reveal`, { nonce });
  assert.equal(dl.status, 200);
  assert.match(dl.headers.get('content-disposition'), /attachment; filename="made_up_file.txt"/);
  assert.equal(await dl.text(), 'made-up-file-contents');
  assert.equal((await result).outcome, 'delivered');
});

test('a wrong token path gets 404 and no state change', async () => {
  const { info, result } = await offer({ text: 'made-up-text-4' });
  const bad = await fetch(info.url.replace(/\/p\/[^/]+$/, '/p/wrong-token'));
  assert.equal(bad.status, 404);
  const ok = await post(`${info.url}/pin`, { pin: PIN });
  assert.match(await ok.text(), /name="nonce"/);
  // finish the transfer so the test server closes
  const nonce = (await (await post(`${info.url}/pin`, { pin: PIN })).text()).match(/name="nonce" value="([^"]+)"/)[1];
  await post(`${info.url}/reveal`, { nonce });
  assert.equal((await result).outcome, 'delivered');
});

test('the transfer expires if the PIN is never entered', async () => {
  const { info, result } = await offer({ text: 'made-up-text-5', ttlMs: 150 });
  assert.equal((await result).outcome, 'expired');
  await assert.rejects(fetch(info.url));
});

test('plain HTTP is refused unless insecureHttp is set', async () => {
  await assert.rejects(startHumanOffer({ pin: PIN, text: 'x', host: '127.0.0.1', port: 0 }), /tls-cert/);
});

test('HTTPS: the page is served over TLS with a made-up self-signed certificate', async (t) => {
  const { execFileSync } = await import('node:child_process');
  const https = await import('node:https');
  const key = path.join(dir, 'made-up.key');
  const cert = path.join(dir, 'made-up.crt');
  try {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', cert,
      '-days', '1', '-subj', '/CN=localhost'], { stdio: 'ignore' });
  } catch {
    return t.skip('openssl not available');
  }
  const { info, result } = await offer({ text: 'made-up-tls-text', insecureHttp: false, tlsCert: cert, tlsKey: key });
  assert.match(info.url, /^https:\/\//);
  const page = await new Promise((resolve, reject) => {
    https.get(info.url, { rejectUnauthorized: false }, (res) => {
      let data = '';
      res.on('data', (c) => (data += c));
      res.on('end', () => resolve({ status: res.statusCode, data }));
    }).on('error', reject);
  });
  assert.equal(page.status, 200);
  assert.match(page.data, /name="pin"/);
  // lock to finish the test
  for (let i = 0; i < 5; i++) {
    await new Promise((resolve, reject) => {
      const req = https.request(`${info.url}/pin`, { method: 'POST', rejectUnauthorized: false,
        headers: { 'content-type': 'application/x-www-form-urlencoded' } }, (res) => { res.resume(); res.on('end', resolve); });
      req.on('error', reject);
      req.end('pin=0000');
    });
  }
  assert.equal((await result).outcome, 'locked');
});

test('partial TLS options (only cert or only key) are refused', async () => {
  await assert.rejects(startHumanOffer({ pin: PIN, text: 'x', tlsCert: '/nonexistent.crt' }), /both --tls-cert and --tls-key/);
  await assert.rejects(startHumanOffer({ pin: PIN, text: 'x', tlsKey: '/nonexistent.key' }), /both --tls-cert and --tls-key/);
});

test('a keep-alive connection cannot brute-force PINs after lockout', async () => {
  const { info, result } = await offer({ text: 'made-up-keepalive-secret' });
  const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
  const postPin = (pin) => new Promise((resolve, reject) => {
    const req = http.request(`${info.url}/pin`, {
      method: 'POST',
      agent,
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
    }, (res) => {
      let data = '';
      res.on('data', (c) => (data += c));
      res.on('end', () => resolve({ status: res.statusCode, data }));
    });
    req.on('error', reject);
    req.end(`pin=${pin}`);
  });
  try {
    for (let i = 0; i < 5; i++) await postPin('0000');
    assert.equal((await result).outcome, 'locked');
    await assert.rejects(async () => {
      const r = await postPin(PIN);
      if (r.status === 410 || !r.data.includes('name="nonce"')) throw new Error('blocked');
    });
  } finally {
    agent.destroy();
  }
});

test('a disallowed address gets 403 in human mode', async () => {
  const { info, result } = await offer({ text: 'x', allow: ['10.255.255.1'], ttlMs: 200 });
  const res = await fetch(info.url);
  assert.equal(res.status, 403);
  assert.equal((await result).outcome, 'expired');
});
