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
import readline from 'node:readline';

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

function stderr(line) {
  process.stderr.write(`${line}\n`);
}

async function cmdKeygen() {
  const pair = generateKeyPair();
  const keyId = keyIdOf(pair.publicKey);
  const file = keyPath(keyId);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify({ keyId, ...pair }), { mode: 0o600 });
  process.stdout.write(`${JSON.stringify({ keyId, publicKey: pair.publicKey })}\n`);
  stderr(`private key stored locally for keyId ${keyId} (not printed)`);
  return 0;
}

async function readPin(values) {
  if (values['pin-env']) {
    const v = process.env[values['pin-env']];
    if (v === undefined) throw new Error(`env variable ${values['pin-env']} is not set`);
    return validatePin(v);
  }
  if (values['pin-prompt']) {
    if (!process.stdin.isTTY) throw new Error('--pin-prompt needs an interactive terminal');
    const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
    const pin = await new Promise((resolve) => rl.question('PIN for the page (4-12 digits): ', resolve));
    rl.close();
    return validatePin(pin.trim());
  }
  throw new Error('human mode needs --pin-prompt or --pin-env <VAR>');
}

async function cmdOfferHuman(values) {
  const pin = await readPin(values);
  let input;
  if (values.file !== undefined) input = { filePath: values.file };
  else if (values.stdin) input = { text: (await readStdin()).toString('utf8') };
  else throw new Error('give --file <path> or --stdin');
  const allow = values.allow ? values.allow.split(',').map((s) => s.trim()).filter(Boolean) : [];
  const outcome = await startHumanOffer({
    pin,
    ...input,
    name: values.name,
    host: values.host ?? '127.0.0.1',
    port: Number(values.port ?? 8443),
    tlsCert: values['tls-cert'],
    tlsKey: values['tls-key'],
    insecureHttp: Boolean(values['insecure-http']),
    allow,
    ttlMs: Math.round(Number(values.ttl ?? 60) * 60 * 1000),
    log: stderr,
    onReady: (info) => {
      process.stdout.write(`${JSON.stringify(info)}\n`);
      stderr(`page ready; the PIN is not printed. Expires ${info.expiresAt}`);
    },
  });
  stderr(`result: ${outcome.outcome} (transfer ${outcome.transferId})`);
  if (outcome.outcome === 'delivered') return 0;
  if (outcome.outcome === 'expired') return 2;
  if (outcome.outcome === 'locked') return 3;
  return 1;
}

async function cmdDrop(values) {
  const pin = await readPin(values);
  const outcome = await startDrop({
    pin,
    host: values.host ?? '127.0.0.1',
    port: Number(values.port ?? 8443),
    tlsCert: values['tls-cert'],
    tlsKey: values['tls-key'],
    insecureHttp: Boolean(values['insecure-http']),
    outDir: values['out-dir'] ? path.resolve(values['out-dir']) : process.cwd(),
    maxBytes: Math.round(Number(values['max-mb'] ?? 100) * 1024 * 1024),
    allow: values.allow ? values.allow.split(',').map((s) => s.trim()).filter(Boolean) : [],
    ttlMs: Math.round(Number(values.ttl ?? 60) * 60 * 1000),
    log: stderr,
    onReady: (info) => {
      process.stdout.write(`${JSON.stringify(info)}\n`);
      stderr(`drop ready; the PIN is not printed. Expires ${info.expiresAt}`);
    },
  });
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
  const ttlMs = Math.round(Number(values.ttl ?? 60) * 60 * 1000);
  if (!(ttlMs > 0)) throw new Error('--ttl must be a positive number of minutes');
  const port = Number(values.port ?? 8765);

  let input;
  if (values.file !== undefined) input = { filePath: values.file };
  else if (values.stdin) input = { stdinData: await readStdin() };
  else throw new Error('give --file <path> or --stdin');

  const outcome = await startOffer({
    recipientPublicKey,
    ...input,
    name: values.name,
    host: values.host ?? '127.0.0.1',
    port,
    allow,
    allowAny: Boolean(values['allow-any']),
    ttlMs,
    log: stderr,
    onReady: (info) => {
      process.stdout.write(`${JSON.stringify(info)}\n`);
      stderr(`waiting for one GET from ${info.allow.join(', ') || 'any address'} until ${info.expiresAt}`);
    },
  });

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

  const result = await fetchTransfer({
    url: values.url,
    token,
    privateKey: stored.privateKey,
    outPath: hasOut ? path.resolve(values.out) : undefined,
    stdout: hasOut ? undefined : process.stdout,
  });
  stderr(JSON.stringify({ status: 'ok', ...result, out: hasOut ? path.resolve(values.out) : 'stdout' }));
  return 0;
}

export async function main(argv) {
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
  try {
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
