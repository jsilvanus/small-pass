// Receiver side: GET the one-time transfer, decrypt, write the file. See PLAN.md.

import fs from 'node:fs';
import { randomBytes } from 'node:crypto';
import { transferIdOf } from './offer.mjs';
import { decryptStream } from './crypto.mjs';

function writeChunk(stream, buf) {
  return new Promise((resolve, reject) => {
    const onError = (e) => {
      stream.off('drain', onDrain);
      reject(e);
    };
    const onDrain = () => {
      stream.off('error', onError);
      resolve();
    };
    stream.once('error', onError);
    if (stream.write(buf)) {
      stream.off('error', onError);
      stream.off('drain', onDrain);
      resolve();
    } else {
      stream.once('drain', onDrain);
    }
  });
}

function abortError(signal) {
  return signal?.reason ?? new DOMException('The operation was aborted', 'AbortError');
}

/**
 * Options: url, token, privateKey (base64 PKCS8), optional signal (AbortSignal),
 * and exactly one of:
 *   outPath  (written with mode 0600 via a .part file, renamed when complete)
 *   stdout   a writable stream, e.g. process.stdout
 * Returns { transferId, bytes, chunks }. Never logs content or keys.
 */
export async function fetchTransfer({ url, token, privateKey, outPath, stdout, signal }) {
  if (!url || !token) throw new Error('url and token are required');
  if (!privateKey) throw new Error('privateKey is required');
  if ((outPath === undefined) === (stdout === undefined)) {
    throw new Error('give exactly one of outPath or stdout');
  }
  const transferId = transferIdOf(token);

  const res = await fetch(url, {
    method: 'GET',
    headers: { authorization: `Bearer ${token}` },
    redirect: 'error',
    signal,
  });
  if (!res.ok) throw new Error(`sender answered HTTP ${res.status} (transfer ${transferId})`);
  if (!res.body) throw new Error('empty response');

  const tmp = outPath !== undefined ? `${outPath}.${randomBytes(6).toString('hex')}.part` : undefined;
  let sink;
  let fileStream;
  let fileErr = null;
  let streamErrorPromise = null;
  if (outPath !== undefined) {
    let rejectStreamError;
    streamErrorPromise = new Promise((_, reject) => {
      rejectStreamError = reject;
    });
    streamErrorPromise.catch(() => {});

    fileStream = fs.createWriteStream(tmp, { mode: 0o600, flags: 'wx' });
    fileStream.on('error', (e) => {
      if (!fileErr) fileErr = e;
      rejectStreamError(fileErr);
    });
    sink = (buf) => {
      if (fileErr) return Promise.reject(fileErr);
      return Promise.race([writeChunk(fileStream, buf), streamErrorPromise]);
    };
  } else {
    sink = (buf) => writeChunk(stdout, buf);
  }

  let onAbort;
  let abortPromise = null;
  if (signal) {
    abortPromise = new Promise((_, reject) => {
      if (signal.aborted) {
        reject(abortError(signal));
        return;
      }
      onAbort = () => reject(abortError(signal));
      signal.addEventListener('abort', onAbort, { once: true });
    });
    abortPromise.catch(() => {});
  }

  const races = [];
  if (streamErrorPromise) races.push(streamErrorPromise);
  if (abortPromise) races.push(abortPromise);

  try {
    if (signal?.aborted) throw abortError(signal);
    const decryptPromise = decryptStream(res.body, privateKey, sink);
    const { bytes, chunks } = races.length
      ? await Promise.race([decryptPromise, ...races])
      : await decryptPromise;

    if (fileStream) {
      if (fileErr) throw fileErr;
      if (signal?.aborted) throw abortError(signal);
      const endPromise = new Promise((resolve, reject) => {
        fileStream.end((err) => (err ? reject(err) : resolve()));
      });
      await Promise.race([endPromise, ...races]);
      if (fileErr) throw fileErr;
      if (signal?.aborted) throw abortError(signal);
      fs.renameSync(tmp, outPath);
    }
    return { transferId, bytes, chunks };
  } catch (err) {
    if (res.body && typeof res.body.cancel === 'function') {
      res.body.cancel(err).catch(() => {});
    }
    if (fileStream) {
      fileStream.destroy();
      fs.rmSync(tmp, { force: true });
    }
    throw err;
  } finally {
    if (signal && onAbort) {
      signal.removeEventListener('abort', onAbort);
    }
  }
}
