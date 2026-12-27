---
name: small-pass
description: Transfer secrets or files once between agents, machines, or a phone using small-pass (E2E encrypted agent-to-agent offer/fetch, human PIN reveal page, person-to-agent drop with publicKey pinning, SSH tunnels, and VPN/Android workflows). Use whenever the user asks to send or receive a secret, credential, key, or file via small-pass.
---

# Using `small-pass`

`small-pass` moves a secret or file once through a short-lived HTTP(S) server. Node.js 20+, zero dependencies. Run as `node bin/small-pass.mjs ...` inside the repo (or `npx --yes small-pass@0.1.0 ...` once published).

## Non-Negotiable Rules

- **Never** print, log, paste, or echo secret content, private keys, or PINs. Work with output files by path only.
- **Never** pass `--token` on the command line (visible in process lists); always set `SMALL_PASS_TOKEN`.
- **Never** put a human/drop link and its PIN in the same chat message.
- **Receiver generates its own keypair** (`keygen`); pass only `publicKey` to the sender, never the private key.
- Delete temporary secret files and close temporary SSH tunnels / proxy routes immediately after transfer.
- Single use: first valid claim consumes the transfer; 5 bad tokens or PINs lock it; default TTL is 60 minutes.

## Mode Selection

| Direction | Command | Transport | Notes |
|---|---|---|---|
| **Agent → Agent** | `keygen` → `offer` → `fetch` | Plain HTTP ok (LAN/VPN/SSH tunnel) | E2E encrypted (X25519 + HKDF-SHA256 + AES-256-GCM) |
| **Agent → Person (browser)** | `offer --human` | HTTPS required (`--tls-cert` + `--tls-key`) | PIN + one-time reveal button; max 50 MB |
| **Person → Agent (browser)** | `drop` | HTTPS required (`--tls-cert` + `--tls-key`) | PIN + chunked P-256 E2E upload to `--out-dir`; max 100 MB |
| **Phone over VPN (Android app `fi.italeino.smallpass`)** | `offer` or `drop --insecure-http` | Plain HTTP over VPN (WireGuard/Tailscale) | Pin `publicKey` from `drop` JSON; Fetch uses X25519 |

## 1. Agent → Agent (`keygen` / `offer` / `fetch`)

**Receiver:**
```bash
node bin/small-pass.mjs keygen
# stdout: {"keyId":"<keyId>","publicKey":"<publicKey>"}
```
Send only `<publicKey>` to the sender. Keep `<keyId>` locally.

**Sender** (run in background):
```bash
node bin/small-pass.mjs offer --to <publicKey> --file <path> --allow <receiver-ip> --host 0.0.0.0 --port 8765 --ttl 60
# Use --stdin instead of --file to read from stdin.
# stdout (line 1): {"transferId","url","token","expiresAt","allow"}
```
Replace `<this-machine-address>` in `url` with the sender's reachable LAN/VPN IP. Pass `url` and `token` to the receiver.

**Receiver (fetch):**
```bash
SMALL_PASS_TOKEN='<token>' node bin/small-pass.mjs fetch --url <url> --key <keyId> --out ./received.bin
# Or --stdout to pipe plaintext directly into another command.
# stderr: {"status":"ok","transferId":"...","bytes":...,"chunks":...,"out":"..."}
```
Verify `transferId` matches the sender's handoff JSON.

## 2. Agent → Person (`offer --human`)

```bash
node bin/small-pass.mjs offer --human --file <path> --pin-prompt \
  --host 0.0.0.0 --port 8443 --tls-cert <cert.pem> --tls-key <key.pem> --name "<label>"
```
- Use `--stdin` for text, `--pin-env <VAR>` only when a person (not the agent) sets the env var.
- `stdout` prints `{"kind","transferId","url","expiresAt","allow"}` (never the PIN).
- Share `url` in chat and the PIN over a separate channel.

## 3. Person → Agent (`drop`)

```bash
node bin/small-pass.mjs drop --pin-prompt --out-dir ./inbox \
  --host 0.0.0.0 --port 8443 --tls-cert <cert.pem> --tls-key <key.pem>
```
- First `stdout` line: `{"kind":"drop","transferId","url","publicKey","expiresAt","maxBytes","allow"}`.
- Final `stdout` line: `{"outcome":"received","transferId","path","size","sha256"}`.
- Use `path` only; do not read or print secret contents into chat.
- For the native Android app (`fi.italeino.smallpass`) over a VPN without TLS, use `--insecure-http --host <pc-vpn-ip> --allow <phone-vpn-ip>` and pass the handoff JSON (including `publicKey`) so the app pins the server key.

## 4. Behind NAT (SSH Reverse Tunnel via VPS)

1. Start `offer` / `drop` on loopback (`--host 127.0.0.1 --allow 127.0.0.1`, plus `--insecure-http` for `human`/`drop` when TLS terminates at the VPS proxy).
2. Reverse tunnel from sender/receiver to VPS loopback only (never `GatewayPorts yes`):
   ```bash
   ssh -N -R 127.0.0.1:9000:127.0.0.1:8765 <vps-user>@<vps-host>
   ```
3. For browser modes, terminate TLS at Caddy/nginx on the VPS and **disable access logging** on the temporary route so `/p/<token>` and `/d/<token>` are not logged.
4. Close SSH tunnels and remove the temporary proxy route once done.

## Exit Codes & Quick Troubleshooting

- **Exit codes:** `0` delivered/fetched/received, `1` error, `2` expired, `3` locked (5 bad tokens/PINs).
- **`403`**: Client IP not in `--allow` (use `127.0.0.1` through tunnels/proxies).
- **`401` / `429`**: Wrong token or PIN; 5 failures lock the transfer permanently — start a new `offer`/`drop`.
- **`410`**: Already claimed, expired, or locked — start a new `offer`/`drop`.
- **Decryption error on `fetch`**: Wrong `--key <keyId>` (does not match the `publicKey` used by `offer`).
