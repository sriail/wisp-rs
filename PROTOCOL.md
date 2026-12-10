# Wisp-CF — Wisp v1.2 (TCP-only) on Cloudflare Workers

This is the wire profile that `wisp-rs` implements. It follows the
[Wisp v1.2 protocol](https://github.com/MercuryWorkshop/wisp-protocol) by
[@ading2210](https://github.com/ading2210) byte for byte, with the platform-driven deviations listed in
section 1. All multi-byte integers are little-endian.

## 1. Deviations from Wisp v1.2 (and why)

| # | Wisp v1.2 | This profile | Reason |
|---|---|---|---|
| 1 | UDP support is mandatory | CONNECT with stream type `0x02` is answered with one CLOSE `0x48`; no state is created | Workers have no raw UDP |
| 2 | Wisp v2 extensions | Not offered. The server speaks v1 only, ignores INFO (`0x05`) and any other unknown packet type | Scope |
| 3 | Server opens any TCP destination | Ports 80/443 may be served with `fetch()` when the client sends plaintext HTTP (section 4) | Saves sockets; same bytes on the wire for the client |
| 4 | Unlimited sessions | One WebSocket session = one Worker invocation, with 6 concurrent connections, 50 subrequests and the plan's CPU limit. The server drains and closes the WebSocket with `1013` before the limits are hit | Platform limits |

Everything else (packet layout, CONTINUE flow control, close reasons, the stream-0 CONTINUE handshake) is
standard Wisp v1.2.

## 2. Transport

* Endpoint: `wss://<host><PATH_PREFIX>…/`. The path must start with `PATH_PREFIX` (default `/`) and end with
  `/`, so `wss://<host>/` and `wss://<host>/wisp/` both work. wsproxy-style `/<host>:<port>` paths get `404`.
* `wss://` only. A plain `http`/`ws` request is refused with `426`, as is a request without
  `Upgrade: websocket`. No subprotocol is selected.
* Every packet is one **binary** WebSocket message. A text message closes the WebSocket with `1003`.
  Messages shorter than 5 bytes are ignored.
* The first message the server sends is `CONTINUE(stream 0, buffer_remaining = 128)`:
  `03 00 00 00 00 80 00 00 00`. Stream 0 means Wisp v1. This is the only unsolicited CONTINUE.

## 3. Packets

| Field | Type | Notes |
|---|---|---|
| Packet type | `u8` | `0x01` CONNECT, `0x02` DATA, `0x03` CONTINUE, `0x04` CLOSE. Others are ignored |
| Stream ID | `u32` LE | Client-chosen |
| Payload | rest | No length prefix |

### CONNECT (client → server)

Payload: `stream_type: u8 | port: u16 LE | hostname: UTF-8 (rest of the packet)`.
Checked in this order, each failure answered with exactly one CLOSE and no stream state:

1. payload shorter than 4 bytes, or hostname not UTF-8 → `0x41`
2. stream type `0x02` (UDP) → `0x48`
3. stream type not `0x01` → `0x41`
4. port 0, empty hostname, hostname > 253 bytes, whitespace or control characters → `0x41`
5. policy block → `0x48`: `localhost`, `*.localhost`, `*.internal`, port 25, and IP literals in
   loopback / private / link-local / CGNAT / multicast / reserved ranges (v4 and v6, including v4-mapped)
6. stream ID already live → the duplicate is **ignored** (the live stream is not disturbed)
7. session draining or subrequest budget exhausted → `0x49`

### DATA

* Client → server: appended to that stream's own FIFO. DATA for an unknown or closed stream is ignored.
  More than 128 queued packets or 4 MiB queued bytes means the client overran its window → `0x49`.
* Server → client: at most 16 KiB of payload per packet. There is no Wisp window in this direction; the
  server yields between chunks and never buffers a whole response.

### CONTINUE (server → client)

`buffer_remaining: u32`. The server sends it for a stream when the free window has grown by at least half
the buffer (64 packets) since the last CONTINUE, so at the latest once per full buffer. The advertised value
never overstates capacity: it is `128 − queued − packets the client may still have in flight`, which is never
more than `128 − queued`. Client CONTINUEs are ignored.

### CLOSE

`reason: u8`. A client CLOSE cancels the stream at once (aborts the fetch / closes the socket) and is never
echoed. The server sends at most one CLOSE per stream and no DATA after it.

| Reason | When the server sends it |
|---|---|
| `0x02` | Upstream EOF, or a normal end (`Connection: close`, HTTP/1.0, local 413/431/400/501 replies) |
| `0x03` | Read/write error, or a fetch failing mid-body (a truncated chunked body can't be repaired) |
| `0x41` | Malformed CONNECT, bad port or hostname |
| `0x42` | DNS failure / no route |
| `0x43` | Socket open timeout (10 s) or queue wait timeout (15 s) |
| `0x44` | Connection refused |
| `0x47` | Idle: no traffic either way for 60 s (5 s for raw streams while other raw streams are waiting for a head) |
| `0x48` | UDP requested, policy block, or `connect()` refused the address (Cloudflare ranges, loops) with no SOCKS5 upstream configured |
| `0x49` | Queue full, window overrun, subrequest or CPU budget drain |

`0x01` is avoided and `0x81` is client-only.

## 4. How streams are served

* **Ports 80 and 443** are sniffed: the server waits (up to 2 s, without spending anything) for the
  stream's first bytes.
  * A plaintext request (`GET `, `POST `, `PUT `, `HEAD `, `DELETE `, `OPTIONS `, `PATCH `) is served with
    `fetch()`. The URL comes from the **CONNECT** host and port (`https` for 443), never from the `Host`
    header. Hop-by-hop headers are dropped and redirects are not followed (`redirect: manual`). Request
    bodies are Content-Length or chunked (decoded), up to 1 MiB (`413` beyond). `Expect: 100-continue` is
    answered locally. The response is HTTP/1.1 with the real status and reason, every `Set-Cookie` on its own
    line, a decoded body (no stale `Content-Encoding`), and `Transfer-Encoding: chunked` framing (HEAD keeps
    the upstream `Content-Length`; 1xx/204/304 have no body). Keep-alive works: each further request on the
    stream is a new `fetch()`, served strictly in order, and an idle keep-alive stream holds no head.
  * Anything else is passed through raw with `connect()` (`secureTransport: "off"`): TLS records
    (`16 03 …`, which is what epoxy-tls and libcurl.js send, because they run TLS inside the client),
    `CONNECT`, WebSocket `Upgrade`, unknown protocols, or nothing at all within 2 s. Every byte already
    received is replayed first.
* **Any other port** is passed through raw with `connect()`.

**HTTPS to Cloudflare-fronted sites fails in production.** `connect()` may not open sockets to
Cloudflare's own IP ranges, and the client's TLS can't be turned into a `fetch()`. Such streams end with
CLOSE `0x48` (or `0x44`/`0x42`, depending on the runtime's error text). HTTPS to other hosts works.

**Optional SOCKS5 upstream.** With `SOCKS5_URL` set, a raw stream whose `connect()` is refused with
Cloudflare's "proxy request failed, cannot connect to the specified address" error (also returned for DNS
failures) is retried through the SOCKS5 proxy (RFC 1928 CONNECT with the hostname unresolved, optional
RFC 1929 username/password). The bytes are unchanged and the client's TLS stays end to end. Proxy replies
map to: `0x02` → `0x48`, `0x03`/`0x04` → `0x42`, `0x05` → `0x44`, `0x06` → `0x43`, `0x08` → `0x41`, other
failures → `0x03`. A failure of the proxy itself (unreachable, bad reply, rejected credentials) is `0x03`.
`SOCKS5_MODE=always` sends every raw stream through the proxy. Plain-HTTP streams served with `fetch()`
never use it.

## 5. Limits (per WebSocket session)

| Limit | Value | Behaviour |
|---|---|---|
| Concurrent outbound connections | 6 tokens | `fetch()` holds a token until response headers arrive; a raw socket holds one for its lifetime |
| Heads | 4 fetch + 2 connect (`FETCH_HEADS` 1–4, `CONNECT_HEADS` 1–3) | Raw TCP concurrency equals `CONNECT_HEADS`; further raw streams wait in the queue |
| Queues | 64 fetch / 32 connect | Full → `0x49`; waiting more than 15 s → `0x43` |
| Subrequests | each `fetch()` and each `connect()` counts 1 | At 47 (`SUBREQUEST_SOFT_LIMIT`) the session drains |
| CPU | deterministic "CPU units" (1 per packet, +1 per 4 KiB, +10 per HTTP head, +5 per job start) | At `CPU_UNITS_SOFT` the session drains |

**Drain:** new CONNECTs and not-yet-started streams get `0x49`; active streams get up to 3 s to finish; then
every remaining stream gets `0x49` and the WebSocket is closed with **`1013`** ("try again later").
Wisp has no session resume, so **clients must reconnect** to get a fresh budget. Note that epoxy-tls
2.1.20 doesn't reconnect by itself (later requests fail with `MuxTaskEnded`). The embedding app must create
a new transport when that happens.
