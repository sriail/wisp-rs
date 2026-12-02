// EXPERIMENTAL hybrid transport for wisp-rs.
//
// Wraps an existing bare-mux/proxy-transports transport (epoxy-transport by default) and keeps
// every request on it (end-to-end TLS over Wisp). Only when a request fails *before any response
// headers arrived* does it retry the whole request through the Worker's plain-HTTP endpoint
// (`{PATH_PREFIX}fetch/`), which performs it with fetch(). That reaches Cloudflare-hosted sites,
// whose IPs the Worker's connect() cannot open.
//
// epoxy-tls does not expose the Wisp CLOSE reason (every pre-header failure surfaces as
// "tls handshake eof"), so the trigger is "failed before headers", not "blocked": a dead host or
// DNS failure also gets one /fetch attempt, then errors normally and is never cached.
//
// Caching uses failure *speed* as the "blocked" signal: the Worker refuses a Cloudflare-owned
// address within milliseconds, so the Wisp attempt fails in well under a second, whereas a busy
// session fails slowly (queue/connect timeouts of 10–15 s). Every pre-header failure still falls
// back, but only a fast one pins the host to /fetch, so transient congestion cannot move a
// non-Cloudflare host off end-to-end TLS for the whole TTL.
//
// When the Wisp session itself has ended (epoxy reports "MuxTaskEnded" after the server's 1013
// drain and never reconnects), the inner transport is recreated and the request retried on Wisp
// once before falling back.
//
// Usage with bare-mux: setTransport("<url>/hybrid-transport.mjs", [{ wisp, epoxyModule, ... }])
// Options:
//   wisp          Wisp URL (wss://…/), passed to the inner transport.
//   fetchUrl      the /fetch endpoint; default https://<wisp host>/fetch/ (set it explicitly when
//                 the Worker uses a secret PATH_PREFIX).
//   inner         an already-constructed transport to wrap (tests, custom setups).
//   epoxyModule   module URL/specifier to import the inner EpoxyTransport from when `inner` is
//                 not given (default "@mercuryworkshop/epoxy-transport").
//   routeTtlMs    how long a host stays on the /fetch route after a successful fallback
//                 (default 10 minutes).
//   fastFailureMs a Wisp failure at most this long after the request started counts as "blocked"
//                 and may pin the host to /fetch (default 3000).
//   fetch         fetch implementation (default globalThis.fetch).

export const REQUEST_HEADER = "x-wisp-fetch-request";
export const RESPONSE_HEADER = "x-wisp-fetch-response";
export const ERROR_HEADER = "x-wisp-fetch-error";
/// Conservative cap: Cloudflare limits total request header size; oversize envelopes are not sent.
export const MAX_ENVELOPE_BYTES = 32 * 1024;
export const DEFAULT_ROUTE_TTL_MS = 10 * 60 * 1000;
export const DEFAULT_FAST_FAILURE_MS = 3000;

/** epoxy's error once its Wisp WebSocket is gone; it does not reconnect on its own. */
export function isSessionEnded(err) {
  return /MuxTaskEnded|Multiplexor task ended/i.test(String(err?.message ?? err));
}

/** Only a quick pre-header failure looks like the Worker refusing a Cloudflare-owned address. */
export function shouldPinRoute(failedAfterMs, fastFailureMs = DEFAULT_FAST_FAILURE_MS) {
  return failedAfterMs <= fastFailureMs;
}

const BODYLESS_METHODS = new Set(["GET", "HEAD"]);

/** `{method, url, headers: [[name, value]]}` → header-safe string (percent-encoded JSON). */
export function encodeRequestEnvelope({ method, url, headers }) {
  return encodeURIComponent(JSON.stringify({ m: method, u: url, h: headers.map(([k, v]) => [String(k), String(v)]) }));
}

/** Header value → `{status, statusText, headers}`; each Set-Cookie becomes its own entry. */
export function decodeResponseEnvelope(value) {
  if (!value) throw new Error("missing x-wisp-fetch-response header");
  const j = JSON.parse(decodeURIComponent(value));
  if (!Number.isInteger(j.s) || typeof j.t !== "string" || !Array.isArray(j.h) || !Array.isArray(j.c)) {
    throw new Error("malformed x-wisp-fetch-response envelope");
  }
  const headers = j.h.map(([k, v]) => [k, v]);
  for (const c of j.c) headers.push(["set-cookie", c]);
  return { status: j.s, statusText: j.t, headers };
}

export function defaultFetchUrl(wispUrl) {
  const u = new URL(wispUrl);
  u.protocol = u.protocol === "ws:" ? "http:" : "https:";
  u.pathname = "/fetch/";
  u.search = "";
  u.hash = "";
  return u.href;
}

/**
 * Per-host route cache. A host is only ever written after a /fetch request to it *succeeded*,
 * so a transient failure cannot pin a host to the fallback. Entries expire after `ttlMs`.
 */
export class RouteCache {
  constructor(ttlMs = DEFAULT_ROUTE_TTL_MS, now = () => Date.now()) {
    this.ttlMs = ttlMs;
    this.now = now;
    this.entries = new Map(); // host -> expiry (ms)
  }
  /** "fetch" while a fresh entry exists, otherwise "wisp". */
  route(host) {
    const exp = this.entries.get(host);
    if (exp === undefined) return "wisp";
    if (this.now() >= exp) {
      this.entries.delete(host);
      return "wisp";
    }
    return "fetch";
  }
  recordFetchSuccess(host) {
    this.entries.set(host, this.now() + this.ttlMs);
  }
}

/** Reads any BodyInit once into an ArrayBuffer so the request can be sent a second time. */
export async function bufferBody(body) {
  if (body == null) return null;
  if (body instanceof ArrayBuffer) return body;
  if (ArrayBuffer.isView(body)) return body.buffer.slice(body.byteOffset, body.byteOffset + body.byteLength);
  if (typeof body === "string") return new TextEncoder().encode(body).buffer;
  return await new Response(body).arrayBuffer(); // Blob, ReadableStream, URLSearchParams, FormData
}

export default class HybridTransport {
  ready = false;

  constructor(opts = {}) {
    this.opts = opts;
    this.inner = opts.inner ?? null;
    this.fetchUrl = opts.fetchUrl ?? defaultFetchUrl(opts.wisp);
    this.cache = new RouteCache(opts.routeTtlMs ?? DEFAULT_ROUTE_TTL_MS, opts.now);
    this.fetchImpl = opts.fetch ?? ((...a) => globalThis.fetch(...a));
    this.fastFailureMs = opts.fastFailureMs ?? DEFAULT_FAST_FAILURE_MS;
    this.now = opts.now ?? (() => Date.now());
    this.stats = { wisp: 0, fetch: 0, fallbacks: 0, pinned: 0, reconnects: 0 };
    this.lastRoute = null;
    this.initPromise = null;
    this.reconnectPromise = null;
  }

  async init() {
    if (!this.inner) {
      const mod = await import(this.opts.epoxyModule ?? "@mercuryworkshop/epoxy-transport");
      this.inner = new mod.default(this.opts);
    }
    if (!this.inner.ready) await this.inner.init();
    this.ready = true;
  }

  /** Initialises lazily too: a wrapped transport may be handed over before anyone calls init(). */
  #ensureInit() {
    if (this.ready && this.inner?.ready !== false) return Promise.resolve();
    this.initPromise ??= this.init().finally(() => (this.initPromise = null));
    return this.initPromise;
  }

  /** Replaces a dead inner transport (epoxy never reconnects after its Wisp session ended). */
  #reconnect() {
    this.reconnectPromise ??= (async () => {
      const old = this.inner;
      const fresh = new old.constructor(old.opts ?? this.opts);
      await fresh.init();
      this.inner = fresh;
      this.stats.reconnects++;
    })().finally(() => (this.reconnectPromise = null));
    return this.reconnectPromise;
  }

  async meta() {}

  async request(remote, method, body, headers, signal) {
    await this.#ensureInit();
    const buffered = await bufferBody(body); // before the first attempt, so a retry can resend it
    const httpish = remote.protocol === "http:" || remote.protocol === "https:";
    const host = remote.host;

    if (httpish && this.cache.route(host) === "fetch") {
      const res = await this.#viaFetch(remote, method, buffered, headers, signal);
      this.cache.recordFetchSuccess(host); // refresh the TTL only on success
      return res;
    }

    const started = this.now();
    try {
      // The inner transport resolves once response headers arrived; a rejection therefore means
      // nothing was received yet, so retrying the whole request cannot duplicate a response.
      return await this.#viaWisp(remote, method, buffered, headers, signal);
    } catch (wispErr) {
      const failedAfter = this.now() - started;
      if (!httpish || signal?.aborted) throw wispErr;
      let res;
      try {
        res = await this.#viaFetch(remote, method, buffered, headers, signal);
      } catch (fetchErr) {
        // Both paths failed (dead host, DNS failure, …): surface the original error, cache nothing.
        throw new Error(`${wispErr?.message ?? wispErr} (fetch fallback: ${fetchErr?.message ?? fetchErr})`, { cause: wispErr });
      }
      this.stats.fallbacks++;
      // Cache only after the fallback succeeded, and only when Wisp failed fast (= refused).
      if (shouldPinRoute(failedAfter, this.fastFailureMs)) {
        this.cache.recordFetchSuccess(host);
        this.stats.pinned++;
      }
      return res;
    }
  }

  async #viaWisp(remote, method, buffered, headers, signal) {
    let res;
    try {
      res = await this.inner.request(remote, method, buffered, headers, signal);
    } catch (err) {
      if (!isSessionEnded(err) || signal?.aborted) throw err;
      // The Wisp session itself is gone (e.g. drained with 1013): reconnect once and retry.
      await this.#reconnect();
      res = await this.inner.request(remote, method, buffered, headers, signal);
    }
    this.stats.wisp++;
    this.lastRoute = "wisp";
    return res;
  }

  async #viaFetch(remote, method, buffered, headers, signal) {
    const m = String(method).toUpperCase();
    const envelope = encodeRequestEnvelope({ method: m, url: remote.href, headers });
    if (envelope.length > MAX_ENVELOPE_BYTES) {
      throw new Error(`request headers too large for the /fetch envelope (${envelope.length} bytes)`);
    }
    const res = await this.fetchImpl(this.fetchUrl, {
      method: "POST",
      headers: { [REQUEST_HEADER]: envelope, "content-type": "application/octet-stream" },
      body: BODYLESS_METHODS.has(m) ? undefined : buffered ?? undefined,
      signal,
      cache: "no-store",
    });
    if (res.status !== 200) {
      const why = res.headers.get(ERROR_HEADER);
      try { await res.body?.cancel(); } catch {}
      throw new Error(why ? decodeURIComponent(why) : `/fetch returned HTTP ${res.status}`);
    }
    const env = decodeResponseEnvelope(res.headers.get(RESPONSE_HEADER));
    this.stats.fetch++;
    this.lastRoute = "fetch";
    return { body: res.body, headers: env.headers, status: env.status, statusText: env.statusText };
  }

  connect(url, protocols, requestHeaders, onopen, onmessage, onclose, onerror) {
    // TODO(websocket-fallback): out of scope for this experiment. WebSockets always use the inner
    // transport, so a WebSocket to a Cloudflare-hosted site still fails.
    return this.inner.connect(url, protocols, requestHeaders, onopen, onmessage, onclose, onerror);
  }
}
