// Unit tests for the pure logic of the experimental hybrid transport: `node --test client/`
import test from "node:test";
import assert from "node:assert/strict";
import HybridTransport, {
  encodeRequestEnvelope,
  decodeResponseEnvelope,
  defaultFetchUrl,
  RouteCache,
  bufferBody,
  RESPONSE_HEADER,
  ERROR_HEADER,
  REQUEST_HEADER,
} from "./hybrid-transport.mjs";

test("request envelope matches the Worker's decoder (same bytes as the Rust test)", () => {
  const enc = encodeRequestEnvelope({
    method: "post",
    url: "https://example.com/a?b=1",
    headers: [["content-type", "text/plain"], ["x-é", "✓"]],
  });
  assert.equal(
    enc,
    "%7B%22m%22%3A%22post%22%2C%22u%22%3A%22https%3A%2F%2Fexample.com%2Fa%3Fb%3D1%22%2C%22h%22%3A%5B%5B%22content-type%22%2C%22text%2Fplain%22%5D%2C%5B%22x-%C3%A9%22%2C%22%E2%9C%93%22%5D%5D%7D",
  );
  assert.match(enc, /^[\x21-\x7e]+$/, "header-safe ASCII");
});

test("response envelope decodes status, text, headers and separate Set-Cookies", () => {
  const value = encodeURIComponent(
    JSON.stringify({ s: 302, t: "Found", h: [["location", "/next"]], c: ["a=1; Path=/", "b=2, c"] }),
  );
  assert.deepEqual(decodeResponseEnvelope(value), {
    status: 302,
    statusText: "Found",
    headers: [["location", "/next"], ["set-cookie", "a=1; Path=/"], ["set-cookie", "b=2, c"]],
  });
  assert.throws(() => decodeResponseEnvelope(null), /missing/);
  assert.throws(() => decodeResponseEnvelope(encodeURIComponent('{"s":"200"}')), /malformed/);
});

test("default /fetch URL is derived from the Wisp URL", () => {
  assert.equal(defaultFetchUrl("wss://w.example.workers.dev/wisp/"), "https://w.example.workers.dev/fetch/");
  assert.equal(defaultFetchUrl("ws://localhost:8787/"), "http://localhost:8787/fetch/");
});

test("route cache: TTL expiry", () => {
  let t = 1000;
  const c = new RouteCache(500, () => t);
  assert.equal(c.route("a.com"), "wisp");
  c.recordFetchSuccess("a.com");
  assert.equal(c.route("a.com"), "fetch");
  t += 499;
  assert.equal(c.route("a.com"), "fetch");
  t += 1;
  assert.equal(c.route("a.com"), "wisp", "expired at exactly ttl");
  assert.equal(c.entries.size, 0, "expired entry is dropped");
});

test("bufferBody returns a re-sendable ArrayBuffer for every BodyInit kind", async () => {
  const expect = (buf, s) => assert.equal(new TextDecoder().decode(buf), s);
  assert.equal(await bufferBody(null), null);
  expect(await bufferBody("hi"), "hi");
  expect(await bufferBody(new TextEncoder().encode("xhiy").subarray(1, 3)), "hi");
  expect(await bufferBody(new Blob(["hi"])), "hi");
  expect(await bufferBody(new Response("hi").body), "hi");
});

// ---- HybridTransport routing rules with fakes -------------------------------------------------

function fakeFetchOk(env = { s: 200, t: "OK", h: [["content-type", "text/plain"]], c: [] }, calls = []) {
  return async (url, init) => {
    calls.push({ url, init });
    return new Response("via-fetch", { status: 200, headers: { [RESPONSE_HEADER]: encodeURIComponent(JSON.stringify(env)) } });
  };
}
const fakeFetchFail = (calls = []) => async (url, init) => {
  calls.push({ url, init });
  return new Response("", { status: 502, headers: { [ERROR_HEADER]: encodeURIComponent("upstream fetch failed: dns") } });
};
function fakeInner(behaviour, calls = []) {
  return {
    ready: true,
    async init() {},
    async request(remote, method, body) {
      calls.push({ remote: remote.href, method, body });
      if (behaviour === "fail") throw new Error("tls handshake eof");
      return { body: null, headers: [], status: 200, statusText: "OK" };
    },
  };
}
const hybrid = (inner, fetchImpl, now) =>
  new HybridTransport({ wisp: "wss://w.example/", inner, fetch: fetchImpl, routeTtlMs: 1000, now });

test("Wisp success: /fetch is never called and nothing is cached", async () => {
  const fcalls = [];
  const h = hybrid(fakeInner("ok"), fakeFetchOk(undefined, fcalls));
  const r = await h.request(new URL("https://google.com/"), "GET", null, [], undefined);
  assert.equal(r.status, 200);
  assert.equal(fcalls.length, 0);
  assert.equal(h.cache.route("google.com"), "wisp");
  assert.equal(h.lastRoute, "wisp");
});

test("pre-header failure falls back once, caches only after the fetch path succeeded", async () => {
  let t = 0;
  const icalls = [];
  const fcalls = [];
  const h = hybrid(fakeInner("fail", icalls), fakeFetchOk(undefined, fcalls), () => t);
  const body = new TextEncoder().encode("payload");
  const r = await h.request(new URL("https://example.com/p"), "POST", body, [["content-type", "text/plain"]], undefined);
  assert.equal(r.status, 200);
  assert.equal(await new Response(r.body).text(), "via-fetch");
  assert.equal(h.cache.route("example.com"), "fetch");
  // the same buffered body went to both attempts
  assert.equal(new TextDecoder().decode(icalls[0].body), "payload");
  assert.equal(new TextDecoder().decode(fcalls[0].init.body), "payload");
  assert.equal(fcalls[0].url, "https://w.example/fetch/");
  assert.ok(fcalls[0].init.headers[REQUEST_HEADER]);
  // cached: the next request skips Wisp entirely
  await h.request(new URL("https://example.com/q"), "GET", null, [], undefined);
  assert.equal(icalls.length, 1);
  assert.equal(fcalls.length, 2);
  assert.equal(fcalls[1].init.body, undefined, "GET sends no body");
  // after the TTL, Wisp is tried again
  t = 1000;
  await h.request(new URL("https://example.com/r"), "GET", null, [], undefined);
  assert.equal(icalls.length, 2);
});

test("both paths failing errors normally and does not poison the cache", async () => {
  const h = hybrid(fakeInner("fail"), fakeFetchFail());
  await assert.rejects(
    h.request(new URL("https://dead.invalid/"), "GET", null, [], undefined),
    /tls handshake eof \(fetch fallback: upstream fetch failed: dns\)/,
  );
  assert.equal(h.cache.route("dead.invalid"), "wisp");
});

test("a cached host whose /fetch fails is not refreshed (TTL still runs out)", async () => {
  let t = 0;
  const h = hybrid(fakeInner("fail"), fakeFetchFail(), () => t);
  h.cache.recordFetchSuccess("example.com");
  t = 600;
  await assert.rejects(h.request(new URL("https://example.com/"), "GET", null, [], undefined));
  t = 1000;
  assert.equal(h.cache.route("example.com"), "wisp");
});

test("aborted requests and non-HTTP URLs never fall back", async () => {
  const fcalls = [];
  const h = hybrid(fakeInner("fail"), fakeFetchOk(undefined, fcalls));
  const ac = new AbortController();
  ac.abort();
  await assert.rejects(h.request(new URL("https://example.com/"), "GET", null, [], ac.signal), /tls handshake eof/);
  await assert.rejects(h.request(new URL("wss://example.com/"), "GET", null, [], undefined), /tls handshake eof/);
  assert.equal(fcalls.length, 0);
});

test("oversized header envelopes are refused client-side", async () => {
  const h = hybrid(fakeInner("fail"), fakeFetchOk());
  const big = [["cookie", "x".repeat(40 * 1024)]];
  await assert.rejects(h.request(new URL("https://example.com/"), "GET", null, big, undefined), /too large/);
});
