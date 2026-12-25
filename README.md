# small-pass

Hands a small secret or a file from one machine to another through a short-lived, single-use HTTP server. The data is encrypted end to end, so the orchestrator and the chat only ever pass a public key, a URL and a token.

See [PLAN.md](PLAN.md) for the design, the wire format and the threat model.

Requires Node.js 20 or newer. No dependencies; it uses only Node's built-in `crypto`, `http` and `fetch`.

## Quick use

**Receiver** (needs the data):

```powershell
node bin/small-pass.mjs keygen
```

It prints `{"keyId","publicKey"}`. Pass only the `publicKey` to the sender.

**Sender** (holds the data):

```powershell
node bin/small-pass.mjs offer --to <publicKey> --file .\some-file.bin --allow <receiver-ip> --host 0.0.0.0 --port 8765 --ttl 60
```

or `--stdin` instead of `--file`. It prints `{"transferId","url","token","expiresAt"}` once and then waits. Pass `url` and `token` to the receiver.

**Receiver again:**

```powershell
$env:SMALL_PASS_TOKEN = "<token>"
node bin/small-pass.mjs fetch --url <url> --key <keyId> --out .\received.bin
```

Use `--stdout` instead of `--out` to pipe the plaintext into another command.

## Rules that matter

- The first valid `GET` claims the transfer. A second `GET` fails. `HEAD` and wrong tokens do not claim it.
- `--allow <ip>` is required. Other addresses are refused without changing state.
- Five bad tokens lock the transfer.
- The default TTL is 60 minutes. A transfer already in progress is not cut off.
- Nothing about content, keys or the token is written to logs. The token is printed once, in the sender's handoff JSON.
- Output files are written as `<name>.part` and renamed only after the whole stream verified.

## Exit codes

`0` delivered or fetched, `1` failure, `2` expired, `3` locked.

## Tests

```powershell
npm test
```

The tests use made-up data only.
