# small-pass — plan

Purpose: let an agent on one computer hand a small secret or a file (or a larger file) to an agent on another computer, through a short-lived HTTP server, with the data encrypted so the orchestrator and the chat never see it.

## Actors

- **Receiver** — the machine that needs the data. It creates a key pair and passes only the **public key** to the sender.
- **Sender** — the machine that holds the data. It encrypts to the receiver's public key, starts a one-time HTTP server, and passes the **URL + access token** to the receiver.
- **Orchestrator / chat** — relays the public key, the URL and the token. It must be able to do nothing with the data: no private key is ever passed, and the payload is ciphertext.

## Flow

1. Receiver: `small-pass keygen` → stores the private key in `~/.small-pass/keys/<keyId>.key` (mode 0600), prints `{keyId, publicKey}`. Only the printed public key is passed on.
2. Sender: `small-pass offer --to <publicKey> (--file PATH | --stdin) --allow <receiver-ip> --ttl 60` → prints `{transferId, url, token, expiresAt}` and keeps serving.
3. Orchestrator passes `url` and `token` to the receiver agent (the token via the `SMALL_PASS_TOKEN` env var, preferably).
4. Receiver: `small-pass fetch --url <url> --key <keyId> --out <path>` (token from env) → decrypts and writes the file with mode 0600 via a `.part` file that is renamed only on success. Prints `{transferId, bytes, chunks}` to stderr. `--stdout` pipes plaintext into another command instead.
5. The server closes after the first successful GET, after expiry, or after repeated bad tokens.

## Cryptography (no custom primitives)

- Key agreement: X25519 (Node `crypto`). Sender generates an **ephemeral** X25519 key pair per transfer; it sends its public key in the header.
- Key derivation: HKDF-SHA256 over the ECDH secret, with a random 32-byte salt, info `small-pass v1 file key`.
- Payload: AES-256-GCM, **chunked** (1 MiB plaintext chunks) so large files stream without being held in memory.
  - Nonce per chunk = 12-byte random base nonce XOR chunk index (big-endian, last 8 bytes).
  - AAD per chunk = full header bytes + chunk index + final flag. This binds the header, the order and the end of the stream, so reordering, tampering or truncation fails.
  - The last chunk carries the final flag. A stream that ends without it is rejected as truncated.
- Frame layout on the wire: `[4-byte BE header length][header JSON]` then frames `[1-byte final flag][4-byte BE body length][ciphertext][16-byte tag]`.
- Only the receiver's private key can derive the file key. The orchestrator sees the URL, the token and the public keys, none of which reveal the data.

## Access control and single use

- Token: 32 random bytes, base64url. Compared with `timingSafeEqual`. Only the sender's offer prints it.
- `transferId` = first 12 hex chars of SHA-256(token). Both sides print it, so each machine can tell which transfer it holds. This fixes the earlier "which token do I have" confusion.
- Only `GET /transfer` with the correct Bearer token claims the transfer. `HEAD`, other methods, and wrong tokens never consume it. This fixes the earlier HEAD-consumes-token bug.
- First valid GET claims it. A second GET gets `410 Gone`. A broken transfer is not retried. The sender must offer again.
- `--allow <ip>[,ip]` is required unless `--allow-any` is given. Other addresses get `403` without changing state.
- After 5 bad tokens the offer closes itself (`locked`). This stops brute force.
- Default TTL is 60 minutes, not 10. A transfer that is already being sent is not cut off by the TTL.
- Plain HTTP is acceptable only because the payload is encrypted end to end. Use it on a trusted LAN or behind a tunnel.

## Logging rules

- Nothing about content, keys or token is ever written to logs. Status lines contain only the transfer id, the client address, outcomes and byte counts.
- The token is printed exactly once on stdout, as the handoff JSON. Stdin data is never echoed.
- Stdout is reserved for JSON handoff data (offer) and for the plaintext when `fetch --stdout` is used.

## Out of scope (for now)

- Publishing to npm, installing on the Pi or the operator PC (not asked for).
- Multi-file bundles, resumable transfers, and TLS certificates. These are follow-ups if Juha asks.

## Implementation layout

- `src/crypto.mjs` — key generation, sealer, frame encoder, frame decoder (streaming).
- `src/offer.mjs` — one-time HTTP server with state machine, allow list, lockout, TTL.
- `src/fetch.mjs` — client: GET, decrypt, write `.part` then rename.
- `src/cli.mjs` — command parsing (`keygen`, `offer`, `fetch`).
- `bin/small-pass.mjs` — executable entry point.
- `test/*.test.mjs` — `node --test` suite using made-up data only.

## Test plan (made-up data only)

- Round trip: a small text value, and a ~3.5 MB random file split into several chunks, compared by SHA-256.
- Single use: HEAD does not claim; wrong token does not claim; first GET succeeds; second GET gets 410.
- Allow list: a request from a disallowed address gets 403 and leaves the transfer open.
- Expiry: a tiny TTL ends the offer with outcome `expired`.
- Integrity: a flipped ciphertext byte fails; a stream with the final chunk removed fails; a wrong private key fails.
- Lockout: five bad tokens lock the transfer.

## Human mode (a page and a PIN for a person)

Use when an agent must pass something to a person, not to another agent. The person opens a link, enters a PIN, presses once, and then reads the text (with a copy button) or downloads the file. Code: `src/human.mjs`.

How each point is handled:

1. **Phone or another computer, and no WebCrypto.** Browsers offer WebCrypto only on a secure context (HTTPS or localhost). So the page does **not** decrypt anything. The sender decrypts nothing either, because it already holds the plaintext it was given. What protects the content on the way to the person is **TLS**. Human mode refuses plain HTTP unless `--insecure-http` is given, which is for localhost tests only. Use `--tls-cert` and `--tls-key`. A self-signed certificate works, but the browser will warn, so a real certificate or a trusted local CA is better. Copy uses the clipboard API, with a fallback to `execCommand`.
2. **PIN guessing.** The PIN is 4 to 12 digits, and 6 is recommended. It is compared in constant time. Five wrong PINs lock the transfer (`locked`, exit 3). The PIN is never the only protection: the link carries a 256-bit token as well, and the page is only reachable over TLS. With a 4-digit PIN, an attacker who gets the link gets at most 5 guesses, about 0.05 percent. With 6 digits it is about 0.0005 percent.
3. **Link and PIN through the same chat.** The PIN is never in the handoff JSON, and nothing the tool prints contains it. The PIN comes from `--pin-prompt` (a person types it on the sender's terminal) or from `--pin-env <VAR>` (a variable that a person sets). **Remaining risk:** if the agent that runs the command sets the PIN or reads it, the agent sees it. Then the link and the PIN together are visible to the agent and the chat, and the protection is the same as for a single secret. The safe way is for the person to type the PIN on the sender's terminal, or to set it in the sender's environment, and to pass only the link through the chat.
4. **Previews and opening the link use nothing up.** `GET` and `HEAD` on the page return the PIN form and claim nothing. Only a correct PIN, followed by a press of the reveal button, claims the transfer. The button form carries a one-time nonce that the correct-PIN page issues. A wrong or missing nonce gets 403. The first claim closes the server after the response.
5. **Shown once, nothing cached or logged.** Text is shown once in a read-only box with a copy button. Files are sent as `attachment` downloads. Every page has `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, a per-response CSP nonce, and `noindex`. Nothing about content, PIN or token is logged. Human mode files are limited to 50 MB; use the agent path for larger files.

Human mode does **not** use the agent-to-agent encryption. The sender is trusted to hold the plaintext in memory, which is why the sender's machine must be the one that keeps the data.

Test coverage: `test/human.test.mjs` covers the PIN not leaking into the handoff, views using nothing up, wrong PINs and locking, the one-time nonce, text escaping, file download with a safe name, a wrong token path, expiry, refusal of plain HTTP, and a TLS page with a made-up self-signed certificate.
