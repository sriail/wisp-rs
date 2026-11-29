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

Options: `--quick` skips the long transfers and the drain tests; `--only=<text>` runs only the tests whose
name contains `<text>`.

Locally, `run.mjs dev` sets `DEBUG_STATS=1` (one stats line per session in the wrangler output) and raises
`CPU_UNITS_SOFT`, because local workerd has no CPU limit. Local runs accept wrangler's self-signed
certificate. Production runs verify TLS. In local mode, HTTPS to Cloudflare-fronted hosts succeeds, because
local `connect()` isn't restricted. In production it must fail with a mapped CLOSE.
