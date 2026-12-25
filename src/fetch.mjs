// Receiver side: GET the one-time transfer, decrypt, write the file. See PLAN.md.

import fs from 'node:fs';
import { transferIdOf } from './offer.mjs';
import { decryptStream } from './crypto.mjs';

function writeChunk(stream, buf) {
  return new Promise((resolve, reject) => {
    const onError = (e) => reject(e);
    stream.once('error', onError);
    if (stream.write(buf)) {
      stream.off('error', onError);
      resolve();
    } else {
      stream.once('drain', () => {
        stream.off('error', onError);
        resolve();
      });
    }
  });
}

/**
 * Options: url, token, privateKey (base64 PKCS8), and exactly one of
 *   outPath  (written with mode 0600 via a .part file, renamed when complete)
 *   stdout   a writable stream, e.g. process.stdout
 * Returns { transferId, bytes, chunks }. Never logs content or keys.
 */
export async function fetchTransfer({ url, token, privateKey, outPath, stdout }) {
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
  });
  if (!res.ok) throw new Error(`sender answered HTTP ${res.status} (transfer ${transferId})`);
  if (!res.body) throw new Error('empty response');

  let sink;
  let fileStream;
  const tmp = outPath !== undefined ? `${outPath}.part` : undefined;
  if (outPath !== undefined) {
    fileStream = fs.createWriteStream(tmp, { mode: 0o600, flags: 'w' });
    sink = (buf) => writeChunk(fileStream, buf);
  } else {
    sink = (buf) => writeChunk(stdout, buf);
  }

  try {
    const { bytes, chunks } = await decryptStream(res.body, privateKey, sink);
    if (fileStream) {
      await new Promise((resolve, reject) => {
        fileStream.end((err) => (err ? reject(err) : resolve()));
      });
      fs.renameSync(tmp, outPath);
    }
    return { transferId, bytes, chunks };
  } catch (err) {
    if (fileStream) {
      fileStream.destroy();
      fs.rmSync(tmp, { force: true });
    }
    throw err;
  }
}
