<div align="center">
 <img src="./wisp-rs.svg" alt="wisp-rs logo" width="200" />
  <h1><strong>wisp-rs</strong></h1>
  <p><strong>Wisp v1.2 (TCP) for Cloudflare Workers, in Rust</strong></p>
</div>

---

**wisp-rs** is a [Wisp v1.2](https://github.com/MercuryWorkshop/wisp-protocol) server (by `@ading2210`)
that runs as a Cloudflare Worker. It carries many TCP streams over one `wss://` WebSocket, for clients such
as [`epoxy-tls`](https://github.com/MercuryWorkshop/epoxy-tls) and [`libcurl.js`](https://github.com/MercuryWorkshop/libcurl-transport). The wire profile, including
every deviation from Wisp v1.2, is in [PROTOCOL.md](./PROTOCOL.md).

> [!WARNING]
> Early-stage project. Read **Limitations** before relying on it.

## How it works

* **Ports 80/443 are sniffed.** Plaintext HTTP requests are served with the Worker's `fetch()`, with
  keep-alive, chunked responses, decoded bodies, separate `Set-Cookie` headers and manual redirects.
  Everything else (the client's own TLS, WebSocket upgrades, unknown protocols) is passed through raw with
  `connect()`.
  
* **Other ports** go raw over `connect()`. The server never adds or removes TLS for security.

* **Optional SOCKS5 fallback:** with `SOCKS5_URL` set, a raw stream whose direct `connect()` is
  *rejected* is retried once through a SOCKS5 proxy. See [SOCKS5 fallback](#socks5-fallback).
  
* **Per session:** 4 fetch heads and 2 connect heads share the platform's 6 connection tokens. Extra work
  waits in bounded queues instead of failing.
  
* **Budgets:** every `fetch()`/`connect()` counts against the 50-subrequest Free-plan limit, and a
  deterministic CPU-unit meter tracks the 10 ms Free-plan CPU limit. Before either limit is reached the
  session drains and closes the WebSocket with code **1013**, and clients reconnect for a fresh budget.
  
* **No UDP:** `CONNECT` with stream type UDP gets CLOSE `0x48`. If UDP support is on the 2027 bingo-card for
* the Workerd runtime, a new pr will be made to add a udp slop.

## Limitations

1. **HTTPS to Cloudflare-fronted sites does not work.** epoxy-tls and libcurl.js do TLS in the client, so
   the Worker must open a raw socket, and `connect()` refuses Cloudflare's own IP ranges. Those streams end
   with CLOSE `0x48`/`0x44`. HTTPS to other hosts works. The Worker can't fix this itself, but with
   [`SOCKS5_URL`](#socks5-fallback) set those streams are retried through your SOCKS5 proxy.
   
3. **47 subrequests per WebSocket session** on the Free plan (each HTTP request on a plain-HTTP stream and
   each raw connection counts as one). The session then closes with `1013`. **epoxy-tls 2.1.20 does not
   reconnect by itself.** Later requests fail with `MuxTaskEnded` until the app creates a new transport
   (for example by calling bare-mux `setTransport` again). Workers Paid raises the limit (set
   `SUBREQUEST_SOFT_LIMIT` to match your plan).
   
5. **Raw TCP concurrency is `CONNECT_HEADS` (default 2, max 3).** Further raw streams, which includes every
   HTTPS host, queue. An idle raw stream is closed after 5 s when others are waiting, and after 60 s
   otherwise.
   
7. **CPU.** Measured on a Free-plan account, the platform kills a session (abnormal close `1006`) after
   about 27k–33k CPU units, which is roughly 55–65 MiB relayed. `CPU_UNITS_SOFT = 16000` (about 60% of that)
   makes the session drain cleanly with `1013` at roughly 30–40 MiB instead. Raise it on Workers Paid and
   re-measure with `test/calibrate.mjs`.

## Uses


## Deployment

Prerequisites: a Cloudflare account, Rust stable with `rustup target add wasm32-unknown-unknown`, and
Node.js 22+.

```sh
cd test && npm install            # installs wrangler (and the test clients)
npx wrangler login
cd .. && npx --prefix test wrangler deploy
```

The Worker is served at `wss://wisp-rs.<your-subdomain>.workers.dev/` (any path ending in `/`, for example
`/wisp/`).

**Cloudflare Git builds (Workers Builds):** leave the dashboard's *Build command* **empty** and keep the
default deploy command (`npx wrangler deploy`). The `[build]` command in `wrangler.toml` installs Rust with
rustup when `cargo` is missing and builds with a worker-build that matches the `worker` crate. A dashboard
build command that pins an old worker-build (for example `cargo install --locked worker-build --version
0.1.14`) fails with a wasm-bindgen schema mismatch (0.2.105 vs 0.2.130).

### Configuration (`wrangler.toml` `[vars]`, all optional)

| Var | Default | Meaning |
|---|---|---|
| `FETCH_HEADS` | 4 (1–4) | concurrent plain-HTTP streams |
| `CONNECT_HEADS` | 2 (1–3) | concurrent raw TCP streams |
| `STREAM_BUFFER_PACKETS` | 128 | per-stream window advertised in CONTINUE |
| `SUBREQUEST_SOFT_LIMIT` | 47 | session drains at this many subrequests |
| `CPU_UNITS_SOFT` | 16000 | session drains at this many CPU units (Free-plan calibration) |
| `PATH_PREFIX` | `/` | required path prefix. Use `wrangler secret put PATH_PREFIX` for a secret path |
| `DEBUG_STATS` | off | `1` logs one stats line per session (subrequests, CPU units, token high-water mark, SOCKS5 fallbacks) |
| `SOCKS5_URL` | unset | `socks5h://[USER:PASSWORD@]HOST[:PORT]` used only when a direct `connect()` is rejected. It holds credentials, so set it with `wrangler secret put SOCKS5_URL` |

### SOCKS5 fallback

`SOCKS5_URL` (for example `socks5h://user:p%40ss@proxy.example.com:1080`) adds a fallback for raw
streams. It is never the first choice:

1. Every raw stream (the client's TLS on 443, non-HTTP on 80, every other port) first tries a direct
   `connect()`, as without the variable.
2. Only if that attempt is **rejected** (mapped to `0x48` blocked or `0x44` refused, which is what
   Cloudflare's own IP ranges produce) is the same stream retried once through the proxy, with
   RFC 1929 username/password auth when the URL has credentials. Timeouts, DNS failures and policy
   blocks are never retried, and private/loopback destinations never reach the proxy.
3. The proxy connection is one more subrequest. If the session's budget is gone, the stream closes
   with the original reason.
4. The session remembers each rejected host. Later streams to it go straight to the proxy, so a
   Cloudflare-fronted site costs one subrequest per stream instead of two.

Setting it:

```sh
npx --prefix test wrangler secret put SOCKS5_URL      # production
# Workers Previews (PR / branch preview URLs) do NOT inherit production secrets or vars:
npx --prefix test wrangler preview base-config secret put SOCKS5_URL   # every preview
npx --prefix test wrangler preview secret put SOCKS5_URL --name <branch> # one preview
```

Without it, a preview behaves exactly as if no proxy existed: Cloudflare-fronted HTTPS closes with
`0x48`.

Details:

* Hostnames are always sent to the proxy to resolve (Workers has no local DNS), so `socks5://` behaves
  like `socks5h://`. Percent-encode reserved characters in the user name and password. The port
  defaults to 1080. IPv6 proxies go in brackets.
* Proxy failures map to Wisp CLOSE reasons: refused `0x44`, unreachable `0x42`, not allowed `0x48`,
  TTL expired `0x43`. Login failure and anything else map to `0x03`.
* A `SOCKS5_URL` that is set but malformed makes every request fail with `500 Proxy misconfigured.`, so
  a broken secret is noticed at once. Its value is never logged.
* Plain HTTP on ports 80/443 is still served by `fetch()`, which already reaches Cloudflare-fronted
  sites, and never uses the proxy.

## Client compatibility

| Client | Setting |
|---|---|
| `epoxy-tls` / `@mercuryworkshop/epoxy-transport` | `wisp: "wss://<host>/"` with `wisp_v2: false` |
| `libcurl.js` | WebSocket URL `wss://<host>/` |

## Testing

`test/` contains a byte-level Wisp conformance suite and an end-to-end suite that drives the real
`@mercuryworkshop/epoxy-transport` 3.0.2 / `epoxy-tls` 2.1.20 client. See [test/README.md](./test/README.md).
`cargo test` runs the unit tests (codec, sniffing, flow control, chunked decoding, policy, limits, SOCKS5
URL parsing and handshake).

Developed by Sriail
