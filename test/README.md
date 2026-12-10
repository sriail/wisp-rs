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

Options: `--quick` skips the long transfers and the drain tests; `--only=<text>` runs only the tests whose
name contains `<text>`.

Locally, `run.mjs dev` sets `DEBUG_STATS=1` (one stats line per session in the wrangler output) and raises
`CPU_UNITS_SOFT`, because local workerd has no CPU limit. Local runs accept wrangler's self-signed
certificate. Production runs verify TLS. In local mode, HTTPS to Cloudflare-fronted hosts succeeds, because
local `connect()` isn't restricted. In production it must fail with a mapped CLOSE.

## SOCKS5 upstream (`socks5-e2e.mjs`)

`socks5-server.mjs` is a minimal SOCKS5 server (CONNECT, username/password) that records every CONNECT.
`socks5-e2e.mjs` checks the Worker's optional SOCKS5 upstream:

```sh
node socks5-e2e.mjs                                  # local: starts the test proxy and wrangler dev on :8788
WISP_URL=wss://<worker>/ node socks5-e2e.mjs         # remote: the Worker must have SOCKS5_URL etc. set
WISP_SOCKS5=1 WISP_URL=wss://<worker>/ node run.mjs prod   # regression suites, expecting Cloudflare hosts to work
```

Locally it runs with `SOCKS5_MODE=always`, because local `connect()` never refuses Cloudflare addresses, so the
fallback trigger itself can only be exercised in production. It covers HTTPS to Cloudflare-fronted hosts
through the proxy (hostname sent unresolved, credentials used), plain HTTP staying on `fetch()`, raw TLS through
the proxy, proxy refusals mapped to `0x44`/`0x48`/`0x42`, and rejected credentials mapped to `0x03`.
