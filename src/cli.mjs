// Command line for small-pass. Output rules: stdout carries only the handoff JSON
// (offer) or plaintext (fetch --stdout). Status goes to stderr and never includes
// content, keys, or the token.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { generateKeyPair, keyIdOf } from './crypto.mjs';
import { startOffer } from './offer.mjs';
import { fetchTransfer } from './fetch.mjs';
import { startHumanOffer, validatePin } from './human.mjs';
import { startDrop } from './drop.mjs';

const HELP = `small-pass — single-use encrypted handoff over a short-lived HTTP server

Receiver (the machine that needs the data):
  small-pass keygen
      Creates a key pair. Stores the private key locally (mode 0600) and prints
      {"keyId","publicKey"}. Pass ONLY the printed publicKey on to the sender.

  SMALL_PASS_TOKEN=<token> small-pass fetch --url <url> --key <keyId> --out <path>
  SMALL_PASS_TOKEN=<token> small-pass fetch --url <url> --key <keyId> --stdout
      Fetches the one-time transfer, decrypts it, and writes the file (or stdout).

Sender (the machine that holds the data):
  small-pass offer --to <publicKey> --file <path> --allow <receiver-ip>
  small-pass offer --to <publicKey> --stdin --allow <receiver-ip>
      Encrypts to the receiver's key, prints {"transferId","url","token","expiresAt"}
      once, then serves until claimed, expired, or locked.
      Options: --host (default 127.0.0.1; use 0.0.0.0 on a LAN), --port (default 8765),
               --ttl <minutes> (default 60), --name <label>, --allow-any (not recommended).

Exit codes: 0 delivered / fetched, 1 failure, 2 expired, 3 locked (too many bad tokens).

Human mode (a page and a PIN for a person):
  small-pass offer --human --file <path> --pin-prompt --tls-cert cert.pem --tls-key key.pem
  small-pass offer --human --stdin --pin-env SP_PIN --tls-cert cert.pem --tls-key key.pem
      Serves a page at https://<host>:<port>/p/<token>. The person enters the PIN, then
      presses once. Text is shown once with a copy button; a file is downloaded.
      The PIN is never printed. Give the link through chat and the PIN another way.
      --pin-prompt asks on the terminal (preferred). --pin-env reads an env variable.
      --insecure-http serves plain HTTP for localhost tests only.
      --allow <ip> is optional here; without it, any address may try the PIN.

Drop (a person sends text or a file to this agent):
  small-pass drop --pin-prompt --out-dir <folder> --tls-cert cert.pem --tls-key key.pem
      Prints {"kind":"drop","transferId","url","expiresAt","maxBytes"}. The person opens the
      url, enters the PIN, and sends. The file is saved in --out-dir; the final line on
      stdout is {"outcome":"received","path","size","sha256","transferId"}.
      Options: --max-mb (default 100), --ttl <minutes> (default 60), --allow <ip>.
      The PIN is not printed. --insecure-http is for localhost tests only.

Environment: SMALL_PASS_HOME sets the key directory (default ~/.small-pass).
`;

function homeDir() {
  return process.env.SMALL_PASS_HOME || path.join(os.homedir(), '.small-pass');
}

function keyPath(keyId) {
  if (!/^[0-9a-f]{16}$/.test(keyId)) throw new Error('keyId must be 16 hex characters');
  return path.join(homeDir(), 'keys', `${keyId}.key`);
}

function readStdin() {
  return new Promise((resolve, reject) => {
    const chunks = [];
    process.stdin.on('data', (c) => chunks.push(c));
    process.stdin.on('end', () => resolve(Buffer.concat(chunks)));
    process.stdin.on('error', reject);
  });
}

function parsePublicKey(value) {
  if (!value) throw new Error('--to is required (the receiver publicKey)');
  let b64 = value.trim();
  if (b64.startsWith('{')) b64 = JSON.parse(b64).publicKey;
  if (!b64 || Buffer.from(b64, 'base64').length !== 44) throw new Error('not an X25519 public key');
  return b64;
}

function parsePort(val, fallback) {
  if (val === undefined) return fallback;
  const s = typeof val === 'string' ? val.trim() : '';
  const port = typeof val === 'number' ? val : s !== '' ? Number(s) : NaN;
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error('--port must be an integer between 0 and 65535');
  }
  return port;
}

function parseTtlMs(val, fallbackMinutes = 60) {
  const mins = val === undefined
    ? fallbackMinutes
    : (typeof val === 'number' ? val : typeof val === 'string' && val.trim() !== '' ? Number(val.trim()) : NaN);
  if (!Number.isFinite(mins) || mins <= 0) {
    throw new Error('--ttl must be a positive number of minutes');
  }
  const ms = Math.round(mins * 60 * 1000);
  if (!(ms > 0)) throw new Error('--ttl must be a positive number of minutes');
  return ms;
}

function parseMaxBytes(val, fallbackMb = 100) {
  const mb = val === undefined
    ? fallbackMb
    : (typeof val === 'number' ? val : typeof val === 'string' && val.trim() !== '' ? Number(val.trim()) : NaN);
  if (!Number.isFinite(mb) || mb <= 0) {
    throw new Error('--max-mb must be a positive number of MB');
  }
  const bytes = Math.round(mb * 1024 * 1024);
  if (!(bytes > 0)) throw new Error('--max-mb must be a positive number of MB');
  return bytes;
}

async function withAbortSignal(fn) {
  const ac = new AbortController();
  const onSignal = () => ac.abort();
  process.on('SIGINT', onSignal);
  process.on('SIGTERM', onSignal);
  try {
    return await fn(ac.signal);
  } finally {
    process.off('SIGINT', onSignal);
    process.off('SIGTERM', onSignal);
  }
}

function stderr(line) {
  process.stderr.write(`${line}\n`);
}

async function cmdKeygen() {
  const pair = generateKeyPair();
  const keyId = keyIdOf(pair.publicKey);
  const file = keyPath(keyId);
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  fs.writeFileSync(file, JSON.stringify({ keyId, ...pair }), { mode: 0o600, flag: 'wx' });
  process.stdout.write(`${JSON.stringify({ keyId, publicKey: pair.publicKey })}\n`);
  stderr(`private key stored locally for keyId ${keyId} (not printed)`);
  return 0;
}

async function readPin(values, modeLabel = 'human mode') {
  if (values['pin-env']) {
    const v = process.env[values['pin-env']];
    if (v === undefined) throw new Error(`env variable ${values['pin-env']} is not set`);
    return validatePin(v);
  }
  if (values['pin-prompt']) {
    if (!process.stdin.isTTY) throw new Error('--pin-prompt needs an interactive terminal');
    process.stderr.write('PIN for the page (4-12 digits): ');
    const stdin = process.stdin;
    stdin.setRawMode(true);
    stdin.resume();
    let pin = '';
    try {
      pin = await new Promise((resolve, reject) => {
        let buf = '';
        const cleanup = () => {
          stdin.off('data', onData);
          stdin.off('error', onError);
          stdin.off('end', onEnd);
        };
        const onData = (chunk) => {
          const str = Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk);
          for (const ch of str) {
            if (ch === '\r' || ch === '\n') {
              cleanup();
              resolve(buf);
              return;
            }
            if (ch === '\u0003') {
              cleanup();
              reject(new Error('cancelled'));
              return;
            }
            if (ch === '\u007f' || ch === '\b') {
              buf = buf.slice(0, -1);
              continue;
            }
            if (ch >= ' ') {
              buf += ch;
            }
          }
        };
        const onError = (err) => {
          cleanup();
          reject(err);
        };
        const onEnd = () => {
          cleanup();
          resolve(buf);
        };
        stdin.on('data', onData);
        stdin.once('error', onError);
        stdin.once('end', onEnd);
      });
    } finally {
      stdin.setRawMode(false);
      stdin.pause();
      process.stderr.write('\n');
    }
    return validatePin(pin.trim());
  }
  throw new Error(`${modeLabel} needs --pin-prompt or --pin-env <VAR>`);
}

async function cmdOfferHuman(values) {
  const pin = await readPin(values, 'human mode');
  let input;
  if (values.file !== undefined) input = { filePath: values.file };
  else if (values.stdin) input = { text: (await readStdin()).toString('utf8') };
  else throw new Error('give --file <path> or --stdin');
  const allow = values.allow ? values.allow.split(',').map((s) => s.trim()).filter(Boolean) : [];
  const port = parsePort(values.port, 8443);
  const ttlMs = parseTtlMs(values.ttl, 60);
  const outcome = await withAbortSignal((signal) =>
    startHumanOffer({
      pin,
      ...input,
      name: values.name,
      host: values.host ?? '127.0.0.1',
      port,
      tlsCert: values['tls-cert'],
      tlsKey: values['tls-key'],
      insecureHttp: Boolean(values['insecure-http']),
      allow,
      ttlMs,
      signal,
      log: stderr,
      onReady: (info) => {
        process.stdout.write(`${JSON.stringify(info)}\n`);
        stderr(`page ready; the PIN is not printed. Expires ${info.expiresAt}`);
      },
    }),
  );
  stderr(`result: ${outcome.outcome} (transfer ${outcome.transferId})`);
  if (outcome.outcome === 'delivered') return 0;
  if (outcome.outcome === 'expired') return 2;
  if (outcome.outcome === 'locked') return 3;
  return 1;
}

async function cmdDrop(values) {
  const pin = await readPin(values, 'drop');
  const port = parsePort(values.port, 8443);
  const maxBytes = parseMaxBytes(values['max-mb'], 100);
  const ttlMs = parseTtlMs(values.ttl, 60);
  const outcome = await withAbortSignal((signal) =>
    startDrop({
      pin,
      host: values.host ?? '127.0.0.1',
      port,
      tlsCert: values['tls-cert'],
      tlsKey: values['tls-key'],
      insecureHttp: Boolean(values['insecure-http']),
      outDir: values['out-dir'] ? path.resolve(values['out-dir']) : process.cwd(),
      maxBytes,
      allow: values.allow ? values.allow.split(',').map((s) => s.trim()).filter(Boolean) : [],
      ttlMs,
      signal,
      log: stderr,
      onReady: (info) => {
        process.stdout.write(`${JSON.stringify(info)}\n`);
        stderr(`drop ready; the PIN is not printed. Expires ${info.expiresAt}`);
      },
    }),
  );
  // Never print content: only the path, size, hash and id.
  process.stdout.write(`${JSON.stringify(outcome)}\n`);
  if (outcome.outcome === 'received') return 0;
  if (outcome.outcome === 'expired') return 2;
  if (outcome.outcome === 'locked') return 3;
  return 1;
}

async function cmdOffer(values) {
  if (values.human) return cmdOfferHuman(values);
  const recipientPublicKey = parsePublicKey(values.to);
  const allow = values.allow ? values.allow.split(',').map((s) => s.trim()).filter(Boolean) : [];
  const ttlMs = parseTtlMs(values.ttl, 60);
  const port = parsePort(values.port, 8765);

  let input;
  if (values.file !== undefined) input = { filePath: values.file };
  else if (values.stdin) input = { stdinData: await readStdin() };
  else throw new Error('give --file <path> or --stdin');

  const outcome = await withAbortSignal((signal) =>
    startOffer({
      recipientPublicKey,
      ...input,
      name: values.name,
      host: values.host ?? '127.0.0.1',
      port,
      allow,
      allowAny: Boolean(values['allow-any']),
      ttlMs,
      signal,
      log: stderr,
      onReady: (info) => {
        process.stdout.write(`${JSON.stringify(info)}\n`);
        stderr(`waiting for one GET from ${info.allow.join(', ') || 'any address'} until ${info.expiresAt}`);
      },
    }),
  );

  stderr(`result: ${outcome.outcome} (transfer ${outcome.transferId})`);
  if (outcome.outcome === 'delivered') return 0;
  if (outcome.outcome === 'expired') return 2;
  if (outcome.outcome === 'locked') return 3;
  return 1;
}

async function cmdFetch(values) {
  if (!values.url) throw new Error('--url is required');
  const token = process.env.SMALL_PASS_TOKEN || values.token;
  if (!token) throw new Error('set SMALL_PASS_TOKEN (preferred) or pass --token');
  if (values.token && !process.env.SMALL_PASS_TOKEN) {
    stderr('warning: --token shows in process lists; prefer SMALL_PASS_TOKEN');
  }
  if (!values.key) throw new Error('--key <keyId> is required');
  const stored = JSON.parse(fs.readFileSync(keyPath(values.key), 'utf8'));
  if (stored.keyId !== values.key) throw new Error('key file does not match keyId');

  const hasOut = values.out !== undefined;
  if (hasOut === Boolean(values.stdout)) throw new Error('give exactly one of --out <path> or --stdout');

  const result = await withAbortSignal((signal) =>
    fetchTransfer({
      url: values.url,
      token,
      privateKey: stored.privateKey,
      outPath: hasOut ? path.resolve(values.out) : undefined,
      stdout: hasOut ? undefined : process.stdout,
      signal,
    }),
  );
  stderr(JSON.stringify({ status: 'ok', ...result, out: hasOut ? path.resolve(values.out) : 'stdout' }));
  return 0;
}

export async function main(argv) {
  try {
    const { values, positionals } = parseArgs({
      args: argv,
      allowPositionals: true,
      strict: true,
      options: {
        to: { type: 'string' },
        file: { type: 'string' },
        stdin: { type: 'boolean' },
        allow: { type: 'string' },
        'allow-any': { type: 'boolean' },
        host: { type: 'string' },
        port: { type: 'string' },
        ttl: { type: 'string' },
        name: { type: 'string' },
        url: { type: 'string' },
        token: { type: 'string' },
        key: { type: 'string' },
        out: { type: 'string' },
        stdout: { type: 'boolean' },
        help: { type: 'boolean', short: 'h' },
        human: { type: 'boolean' },
        'pin-env': { type: 'string' },
        'pin-prompt': { type: 'boolean' },
        'tls-cert': { type: 'string' },
        'tls-key': { type: 'string' },
        'insecure-http': { type: 'boolean' },
        'out-dir': { type: 'string' },
        'max-mb': { type: 'string' },
      },
    });
    const cmd = positionals[0];
    if (!cmd || values.help || cmd === 'help') {
      process.stdout.write(HELP);
      return 0;
    }
    if (cmd === 'keygen') return await cmdKeygen(values);
    if (cmd === 'offer') return await cmdOffer(values);
    if (cmd === 'fetch') return await cmdFetch(values);
    if (cmd === 'drop') return await cmdDrop(values);
    stderr(`unknown command: ${cmd}`);
    return 1;
  } catch (err) {
    // Error messages here never include content or keys.
    stderr(`error: ${err.message}`);
    return 1;
  }
}
