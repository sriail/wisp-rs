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
   with CLOSE `0x48`/`0x44`. HTTPS to other hosts works. This can't be fixed in the Worker alone, but an
   optional **SOCKS5 upstream** (below) routes those streams through a proxy outside Cloudflare.
   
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
| `DEBUG_STATS` | off | `1` logs one stats line per session (subrequests, CPU units, token high-water mark) |
| `SOCKS5_URL` | unset | SOCKS5 upstream: `host`, `host:port` or `socks5h://user:pass@host:port` (see below) |
| `SOCKS5_PORT` | 1080 | overrides the port in `SOCKS5_URL` |
| `SOCKS5_USERNAME` / `SOCKS5_PASSWORD` | unset | proxy credentials (override any in the URL) |
| `SOCKS5_MODE` | `fallback` | `fallback`: use the proxy only when `connect()` refuses a target. `always`: every raw stream |

### SOCKS5 upstream (optional)

When `connect()` refuses a target (Cloudflare's own IP ranges, so most Cloudflare-fronted sites), the
connect head retries the stream through a SOCKS5 proxy. The client's TLS still runs end to end: the proxy
and the Worker only see encrypted bytes. The hostname is sent to the proxy unresolved (`socks5h`), so
`socks5://` and `socks5h://` behave the same. A refused host is remembered for the rest of the session, so
later streams to it go straight to the proxy. Plain HTTP on port 80 keeps using `fetch()` and is not proxied.

Keep credentials out of `wrangler.toml`; store them as secrets (dashes such as `SOCKS5-URL` also work):

```sh
npx --prefix test wrangler secret put SOCKS5_URL        # e.g. socks5h://proxy.example.net:1080
npx --prefix test wrangler secret put SOCKS5_USERNAME
npx --prefix test wrangler secret put SOCKS5_PASSWORD
```

Costs and caveats: a refused-then-proxied stream spends **two** subrequests (one for a host already known
to need the proxy). SOCKS5 itself is unencrypted, so the proxy credentials cross the network in clear text
to the proxy. The proxy must not be on Cloudflare's network. Its own failures (unreachable, bad
credentials) close the stream with `0x03` and log a `[wisp] socks5:` warning. Its refusals map to Wisp
reasons: refused `0x44`, host/network unreachable `0x42`, not allowed `0x48`, TTL expired `0x43`. DNS
failures produce the same `connect()` error as Cloudflare refusals, so they also go to the proxy, which
reports them as unreachable (`0x42`).

## Client compatibility

| Client | Setting |
|---|---|
| `epoxy-tls` / `@mercuryworkshop/epoxy-transport` | `wisp: "wss://<host>/"` with `wisp_v2: false` |
| `libcurl.js` | WebSocket URL `wss://<host>/` |

## Testing

`test/` contains a byte-level Wisp conformance suite and an end-to-end suite that drives the real
`@mercuryworkshop/epoxy-transport` 3.0.2 / `epoxy-tls` 2.1.20 client. See [test/README.md](./test/README.md).
`cargo test` runs the unit tests (codec, sniffing, flow control, chunked decoding, policy, limits, SOCKS5).

Developed by Sriail
