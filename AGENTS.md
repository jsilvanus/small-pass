# AGENTS.md: using small-pass

small-pass moves a secret or a file from one machine to another, once, through a short-lived HTTP server. The data is encrypted for the receiver, or, in human mode, served only behind a PIN over TLS. This guide is for an agent that uses the tool from another project. Read this file first. CLAUDE.md points here, so keep the content in this file only.

Repo: https://github.com/jsilvanus/small-pass (private). Design and threat model: PLAN.md. Node.js 20 or newer. No npm dependencies.

Placeholders below, to replace with real values: `<receiver-ip>`, `<sender-ip>`, `<vps-host>`, `<vps-user>`, `<url>`, `<token>`, `<keyId>`, `<publicKey>`, `<transferId>`, `<pin-var>`.

## 0. Rules for every agent

- Never print, log, paste or store the content, a private key, or a PIN. Use the output file by its path only.
- The receiver makes its own key pair. Pass only the `publicKey` to the sender. Never send the private key anywhere.
- The sender must get the public key from the real receiver. Whoever can swap that key can read the data.
- The token and the URL are the access. Pass them through the orchestrator only if the orchestrator is allowed to see them, and remember that they grant the one fetch.
- The transfer is single use. The first valid GET uses it up. Five wrong tokens lock it. It closes after 60 minutes by default.
- Delete temporary copies of the secret after use.
- Do not change anything on a shared server (for example a VPS) beyond what the task says. Remove any temporary tunnel or proxy rule when the transfer is over.

## 1. Install (each machine, once)

After the first npm release, run any command without installing, with a pinned version:

```bash
npx --yes small-pass@0.1.0 keygen
```

Before that release, use the git clone below. Every command in this guide works either way: replace `node bin/small-pass.mjs` with `npx --yes small-pass@0.1.0`.

```powershell
git clone https://github.com/jsilvanus/small-pass.git
cd small-pass
npm test
```

The tests use made-up data only. The commands below run from the repo folder as `node bin/small-pass.mjs ...`. Key files live in `~/.small-pass/keys`, or in the folder named by `SMALL_PASS_HOME`.

## 2. Agent to agent (direct network)

### Receiver (the machine that needs the data)

```powershell
node bin/small-pass.mjs keygen
```

Prints `{"keyId":"<keyId>","publicKey":"<publicKey>"}`. The private key is stored locally with mode 0600. Pass only `publicKey` to the sender. Keep `keyId`, since fetch needs it.

### Sender (the machine that holds the data)

```powershell
node bin/small-pass.mjs offer --to <publicKey> --file <path-to-file> --allow <receiver-ip> --host 0.0.0.0 --port 8765 --ttl 60
```

Use `--stdin` instead of `--file` to read the data from standard input. Run this in the background; it stays up until the transfer is delivered, expires, or is locked. The first line of stdout is JSON: `{"transferId","url","token","expiresAt","allow"}`. Pass `url` and `token` to the receiver. Do not pass anything else.

`--host` is the address to listen on. `0.0.0.0` listens on all addresses, so the sender's LAN address must be reachable by the receiver. `url` shows `<this-machine-address>` in that case; replace it with the sender's address.

### Receiver again (fetch)

```powershell
$env:SMALL_PASS_TOKEN = "<token>"
node bin/small-pass.mjs fetch --url <url> --key <keyId> --out <path-for-received-file>
```

Bash (Git Bash, Linux, macOS):

```bash
export SMALL_PASS_TOKEN='<token>'
node bin/small-pass.mjs fetch --url <url> --key <keyId> --out ./received.bin
```

Bash, after publish: `npx --yes small-pass@0.1.0 fetch ...`.

Use `--stdout` instead of `--out` to pipe the plaintext into another command. Status goes to stderr as JSON with `transferId`, `bytes` and `chunks`. Compare `transferId` with the sender's line; if they differ, you hold a different transfer.

Set the token only in the environment, not in `--token`, because command-line arguments can be seen in process lists.

Exit codes for `offer`: 0 delivered, 1 failure, 2 expired, 3 locked. For `fetch`: 0 ok, 1 error.

## 3. Human mode (a page and a PIN for a person)

Use this when a person, not an agent, must receive the data. The person opens a link, enters a PIN, presses once, and then reads the text with a copy button or downloads the file.

The link and the PIN must travel separately. Never put both in one chat message. The PIN is not in the tool's output.

### Sender (with a TLS certificate)

```powershell
node bin/small-pass.mjs offer --human --stdin --pin-prompt --host 0.0.0.0 --port 8443 --tls-cert <cert.pem> --tls-key <key.pem> --name "<label shown on the page>"
```

Use `--file <path>` instead of `--stdin` for a file (up to 50 MB). `--pin-prompt` asks the person for the PIN on the terminal, so the agent never sees it. `--pin-env <pin-var>` reads the PIN from an environment variable that the person has set on the sender's machine. The agent that runs this command can still read such a variable if it sets it, so only use it when a person sets it.

The PIN is 4 to 12 digits, and 6 is recommended. `--allow <ip>` is optional in human mode.

The first stdout line is JSON with `url` and `transferId`, and no PIN. Pass `url` through chat. Tell the person the PIN through a different channel. Once the person presses the button, the server closes by itself.

### Plain HTTP is for localhost tests only

`--insecure-http` in place of `--tls-cert` and `--tls-key` serves plain HTTP. A browser can use it only on `localhost`. On a LAN or the internet it exposes the PIN and the secret. The one exception is an SSH tunnel leg in section 4, where the outer tunnel already encrypts the traffic.

## 4. Over an SSH tunnel (sender behind NAT, downloader elsewhere)

Example: a home computer holds the file, and the receiver downloads it through a VPS. The sender never opens a port to the internet.

### What the tool sees through a tunnel

Through a tunnel every request arrives from `127.0.0.1` (the tunnel's local end), not from the real client. So `--allow 127.0.0.1` cannot tell who is fetching, and any process on the sender's machine can reach the port. The tool does not read `X-Forwarded-For` or any similar header, and it never trusts one, so a proxy cannot fake a client address. Use the socket address only.

What still protects the transfer:

- **Agent mode:** the 256-bit token, single use, five-strike lockout, and encryption to the receiver's key. The VPS and the tunnel carry only ciphertext. Someone who only sees the tunnel cannot read the data.
- **Human mode:** the PIN, five-strike lockout, and TLS. The TLS must end at the VPS proxy (see below), so the **VPS operator can see the plaintext of a human-mode secret**. Use agent mode when the VPS must not see the content.

### Sender at home: offer and reverse tunnel

Start the offer, listening only on loopback:

```powershell
node bin/small-pass.mjs offer --to <publicKey> --file <path-to-file> --allow 127.0.0.1 --host 127.0.0.1 --port 8765 --ttl 60
```

For human mode:

```powershell
node bin/small-pass.mjs offer --human --file <path-to-file> --pin-prompt --host 127.0.0.1 --port 8443 --insecure-http --allow 127.0.0.1
```

Here `--insecure-http` is accepted because the leg from home to the VPS runs inside SSH. The TLS certificate sits on the VPS proxy, not here.

Open the reverse tunnel. It binds the VPS side to the VPS's own loopback only:

```powershell
ssh -N -R 127.0.0.1:9000:127.0.0.1:8765 <vps-user>@<vps-host>
```

Use the matching port in human mode (`8443`). Do not add `GatewayPorts yes`, and do not bind to `0.0.0.0` on the VPS.

### Downloader option A: on the VPS itself

Run fetch on the VPS, against its own loopback. Generate the receiver key on the VPS first, and pass the VPS public key to the sender.

```bash
SMALL_PASS_TOKEN='<token>' node bin/small-pass.mjs fetch --url http://127.0.0.1:9000/transfer --key <keyId> --out ./received.bin
```

### Downloader option B: from a laptop, through a second tunnel

Open a local forward from the laptop to the VPS's loopback:

```powershell
ssh -N -L 19000:127.0.0.1:9000 <vps-user>@<vps-host>
```

Then fetch from the laptop, with the laptop's key:

```powershell
$env:SMALL_PASS_TOKEN = "<token>"
node bin/small-pass.mjs fetch --url http://127.0.0.1:19000/transfer --key <keyId> --out .\received.bin
```

### Downloader option C: a person in a browser or on a phone (human mode)

A browser on a phone needs HTTPS for the page to be a secure context. Put a TLS-terminating reverse proxy on the VPS (for example Caddy or nginx) that forwards a public hostname to `127.0.0.1:9000`:

```text
<public-hostname> {
    reverse_proxy 127.0.0.1:9000
}
```

Do not forward plain HTTP from the internet to the port. Open only 443, and only for this hostname. Disable access logging on this temporary route so the capability token in `/p/<token>` or `/d/<token>` is not persisted in proxy logs. The person then opens `https://<public-hostname>/p/<token>`, enters the PIN, and presses once. Every request reaches the tool from `127.0.0.1` (the proxy), so run human mode with `--allow 127.0.0.1` or without `--allow`. The PIN, the token and the single use still apply.

### Closing up

When the transfer is over, check `stdout` and `stderr` of the offer. It exits by itself after delivery, expiry or lockout. Then:

1. Stop the `ssh -N -R` process at home, and stop any `ssh -N -L` process on the laptop.
2. On the VPS, remove the temporary proxy route for the page if one was added for this transfer, and reload the proxy.
3. Delete the temporary received file once it is used.
4. If the transfer expired or was locked, start again from a new offer. A new offer gets a new token.

## 5. Output and exit codes at a glance

| Command | stdout | stderr | Exit |
|---|---|---|---|
| `keygen` | `{"keyId","publicKey"}` | "private key stored locally" | 0 |
| `offer` (agent) | `{"transferId","url","token","expiresAt","allow"}` | status lines, never content | 0 delivered, 1 failed, 2 expired, 3 locked |
| `offer --human` | `{"kind","transferId","url","expiresAt","allow"}` | status lines, never PIN | same |
| `fetch` | plaintext only with `--stdout` | JSON `{"status","transferId","bytes","chunks","out"}` | 0 ok, 1 error |

## 6. Troubleshooting

- `403` on fetch or on the page: the client address is not in `--allow`. Through a tunnel, use `127.0.0.1`.
- `401`: wrong token. Five of these lock the transfer.
- `410`: already used. Start again with a new offer.
- `fetch` fails with a decryption error: the key is not the one the sender used. Check that `--key` is the `keyId` of the receiver that received the `publicKey`.
- The human page does not open on a phone: it needs HTTPS (section 4, option C).
- `human mode needs --tls-cert and --tls-key`: add the certificate, or use `--insecure-http` on localhost or inside a tunnel only.

## 7. What is tested, and what is not

Tested on a Windows machine with Node 24: 20 unit and integration tests, including a multi-chunk file round trip, single use, the allow list, expiry, lockout, tampering, truncation, a wrong key, the human page with a PIN and a press, a file download, and TLS with a made-up self-signed certificate. A real browser on localhost over HTTP showed the PIN page and the one-time secret page with a copy button.

Not tested: the SSH reverse and local tunnels, the VPS proxy with a real certificate, a phone, and two computers talking across a LAN. Treat the tunnel sections as untested until someone runs them.

## 8. Drop: a person sends text or a file to this agent

Use this when a person (usually on a phone) must send something to the agent. The agent opens a drop, gives the person the link, and gives the PIN separately. The person enters the PIN, types text or picks a file or photo, and sends. The data goes straight into a file on this agent's computer. The agent sees the path, size, SHA-256 and transferId, never the content.

Limits: 100 MB by default; 60 minutes; 10 minutes without progress ends it; five wrong PINs lock it. A drop needs HTTPS for the phone (a secure browser context). `--insecure-http` is for localhost tests only.

### Agent: open the drop

PowerShell:

```powershell
node bin/small-pass.mjs drop --pin-prompt --out-dir <folder> --host 0.0.0.0 --port 8443 --tls-cert <cert.pem> --tls-key <key.pem>
```

Bash:

```bash
node bin/small-pass.mjs drop --pin-prompt --out-dir ./inbox --host 0.0.0.0 --port 8443 --tls-cert ./cert.pem --tls-key ./key.pem
```

`--pin-prompt` asks the PIN on the terminal, so this agent never sees it. `--pin-env <VAR>` reads it from a variable a person set. Run the command in the background. Its first stdout line is JSON with `url`, `publicKey`, `transferId` and `expiresAt`. Pass the `url` (and `publicKey` when using a native client over HTTP/VPN) through chat, and tell the person the PIN in another way.

### Agent: wait for the result

The last stdout line, once the person has sent it, is:

```json
{"outcome":"received","transferId":"<transferId>","path":"<path>","size":123,"sha256":"<hex>"}
```

Use `path` only. Do not print or open the file for the chat. Other outcomes: `expired` (exit 2), `locked` (exit 3). A drop that expires or is abandoned deletes its partial file.

### Person: what they do

Open the link, enter the PIN, type text or pick a file, press Send. Wait for "Received." The page can be closed then.

### Notes

- The page is served from the agent's own host. A proxy in front of it (see section 4) can see what the person types, because the page is served through it. Use the sender-side tunnel only with a proxy you trust.
- The upload is split into 1 MiB parts, each encrypted in the browser before it is sent. A dropped connection resumes from the last part.
- `--allow <ip>` is optional. Through a tunnel it cannot identify the person (see section 4).
