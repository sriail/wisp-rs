# wisp-rs tests

Two suites, both run with Node.js 22+ (they need the global `WebSocket`):

* `wisp-raw.mjs` is a byte-level Wisp v1 client. It checks the handshake bytes, CONNECT validation and
  close codes, UDP rejection, policy blocks, ignored frames, text-frame close, plain-HTTP framing
  (chunked, keep-alive, HEAD, POST, `Expect`, cookies, gzip, 204), TLS passthrough, client CLOSE without
  echo, CONTINUE flow control on a 12 MiB transfer, head queueing, the 47-subrequest drain with WebSocket
  close `1013`, and URL rejection.
* `epoxy-e2e.mjs` drives the real client, `@mercuryworkshop/epoxy-transport` 3.0.2 (`epoxy-tls`
  2.1.20-1, byte-identical to the attached tarball): HTTP GET/POST/gzip/cookies, parallel requests, 10 MB
  HTTP and HTTPS downloads, HTTPS to Cloudflare- and non-Cloudflare hosts, and session rotation.

They use public endpoints: `httpbin.org`, `www.google.com`, `proof.ovh.net`, `ping.online.net`,
`tcpbin.com:4242` and `www.cloudflare.com`.

```sh
npm install
node run.mjs dev                 # terminal 1: wrangler dev --local-protocol https on :8787
node run.mjs local               # terminal 2: both suites against wss://localhost:8787/
WISP_URL=wss://wisp-rs.<sub>.workers.dev/ node run.mjs prod
```

`calibrate.mjs` measures the CPU-unit count at which the platform kills a session. Upload a version with the
meter lifted (`npx wrangler versions upload --var CPU_UNITS_SOFT:100000000`), run
`WISP_URL=wss://<preview>/ node calibrate.mjs 3`, and set `CPU_UNITS_SOFT` to about 60% of the lowest value.
On the Free plan sessions were killed at 27k–33k units, so the default is 16000.

`socks5-e2e.mjs` checks the `SOCKS5_URL` fallback against a local Worker. It starts its own SOCKS5 server
(`socks5-proxy.mjs`, with username/password auth) on `127.0.0.1:10800`. It checks that normal raw and TLS
streams connect directly, that a rejected direct connect is retried through the proxy with a hostname
CONNECT and relayed byte-exactly, that login failures and proxy REP codes map to CLOSE reasons, and
that policy-blocked destinations never reach the proxy. It forces a rejection with `localtest.me`
(public DNS for 127.0.0.1) on a closed port. Override that with `REJECT_HOST`.

```sh
node run.mjs dev-socks5          # terminal 1: wrangler dev with SOCKS5_URL pointing at the test proxy
node run.mjs socks5              # terminal 2: the SOCKS5 fallback suite
```

Against a deployed Worker that has `SOCKS5_URL` set, add `WISP_SOCKS5=1`. The Cloudflare-fronted tests then
expect success through the proxy instead of the documented `0x48` failure.

Options: `--quick` skips the long transfers and the drain tests; `--only=<text>` runs only the tests whose
name contains `<text>`.

Locally, `run.mjs dev` sets `DEBUG_STATS=1` (one stats line per session in the wrangler output) and raises
`CPU_UNITS_SOFT`, because local workerd has no CPU limit. Local runs accept wrangler's self-signed
certificate. Production runs verify TLS. In local mode, HTTPS to Cloudflare-fronted hosts succeeds, because
local `connect()` isn't restricted. In production it must fail with a mapped CLOSE.
