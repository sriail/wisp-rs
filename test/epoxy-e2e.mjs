// End-to-end tests through the real epoxy-tls client (@mercuryworkshop/epoxy-transport 3.0.2).
// Usage: WISP_URL=wss://host/ [WISP_MODE=local|prod] node epoxy-e2e.mjs [--quick] [--only=name]
import crypto from "node:crypto";
import EpoxyTransport from "@mercuryworkshop/epoxy-transport";
import { runner, assert, eq, sleep } from "./wisp-client.mjs";

const URL_ = process.env.WISP_URL || "wss://localhost:8787/";
const MODE = process.env.WISP_MODE || "local";
const QUICK = process.argv.includes("--quick");
const R = runner("epoxy-e2e");

// epoxy-tls converts request bodies with `new Request("", ...)`. Browsers resolve "" against the
// page URL; Node has no base URL and throws, so give it one (test-environment shim only).
const NodeRequest = globalThis.Request;
globalThis.Request = class extends NodeRequest {
  constructor(input, init) {
    super(input === "" ? "http://localhost/" : input, init);
  }
};

console.log(`epoxy-e2e against ${URL_} (mode=${MODE})\n`);
const epoxy = new EpoxyTransport({ wisp: URL_, wisp_v2: false });
await epoxy.init();
console.log(`epoxy-tls ${epoxy.client_version.version}\n`);

const withTimeout = (p, ms, what) =>
  Promise.race([p, sleep(ms).then(() => { throw new Error(`${what}: timed out after ${ms} ms`); })]);

async function request(url, { method = "GET", body = null, headers = [], ms = 30000 } = {}) {
  const res = await withTimeout(epoxy.request(new URL(url), method, body, headers, undefined), ms, url);
  const buf = Buffer.from(await withTimeout(new Response(res.body).arrayBuffer(), ms, url + " body"));
  const get = (n) => res.headers.filter(([k]) => k.toLowerCase() === n).map(([, v]) => v);
  return { status: res.status, headers: res.headers, get, body: buf };
}

await R.test("GET http://httpbin.org/get", async () => {
  const r = await request("http://httpbin.org/get?via=epoxy");
  eq(r.status, 200, "status");
  eq(JSON.parse(r.body.toString()).args.via, "epoxy", "echoed arg");
});

await R.test("gzip origin: decoded body, no stale Content-Encoding", async () => {
  const r = await request("http://httpbin.org/gzip");
  eq(r.status, 200, "status");
  eq(r.get("content-encoding").length, 0, "content-encoding stripped");
  eq(JSON.parse(r.body.toString()).gzipped, true, "body decoded");
});

await R.test("POST 100 KB body", async () => {
  const body = crypto.randomBytes(50_000).toString("hex");
  // bare-mux hands epoxy-transport an ArrayBuffer body (strings are rejected by epoxy-tls).
  const bytes = new TextEncoder().encode(body).buffer;
  const r = await request("http://httpbin.org/post", { method: "POST", body: bytes, headers: [["content-type", "text/plain"]] });
  eq(r.status, 200, "status");
  eq(JSON.parse(r.body.toString()).data.length, body.length, "echoed length");
});

await R.test("manual redirect + two separate Set-Cookie headers", async () => {
  const r = await request("http://httpbin.org/cookies/set?a=1&b=2");
  eq(r.status, 302, "status");
  eq(r.get("set-cookie").length, 2, "set-cookie count");
});

await R.test("8 parallel requests (more than the 4 fetch heads)", async () => {
  const rs = await Promise.all(Array.from({ length: 8 }, (_, i) => request(`http://httpbin.org/get?p=${i}`, { ms: 45000 })));
  rs.forEach((r, i) => eq(JSON.parse(r.body.toString()).args.p, String(i), `parallel ${i}`));
});

await R.test("10 MB plain-HTTP download (fetch head, chunked)", async () => {
  const t0 = Date.now();
  const r = await request("http://ping.online.net/10Mo.dat", { ms: 120000 });
  eq(r.status, 200, "status");
  eq(r.body.length, 10_000_000, "size");
  return `${((Date.now() - t0) / 1000).toFixed(1)} s`;
}, { skip: QUICK });

await R.test("HTTPS via passthrough to a non-Cloudflare host (www.google.com)", async () => {
  const r = await request("https://www.google.com/", { ms: 30000 });
  assert([200, 301, 302].includes(r.status), "status " + r.status);
  return `status ${r.status}, ${r.body.length} bytes`;
});

await R.test("HTTPS 10 MB download via passthrough (proof.ovh.net)", async () => {
  const t0 = Date.now();
  const r = await request("https://proof.ovh.net/files/10Mb.dat", { ms: 120000 });
  eq(r.status, 200, "status");
  eq(r.body.length, 10_485_760, "size");
  return `${((Date.now() - t0) / 1000).toFixed(1)} s`;
}, { skip: QUICK });

await R.test("HTTPS to a Cloudflare-fronted host (www.cloudflare.com)", async () => {
  if (process.env.WISP_SOCKS5) {
    // The Worker has SOCKS5_URL set: the rejected direct connect is retried through the proxy.
    const r = await request("https://www.cloudflare.com/", { ms: 25000 });
    eq(r.status, 200, "status via SOCKS5 fallback");
    return `status ${r.status} via SOCKS5 fallback`;
  }
  try {
    const r = await request("https://www.cloudflare.com/", { ms: 25000 });
    if (MODE === "prod") throw new Error("expected failure in production, got " + r.status);
    return `local dev: status ${r.status} (production is expected to fail)`;
  } catch (e) {
    if (MODE !== "prod") return `local dev: failed (${String(e.message).slice(0, 80)})`;
    assert(!/timed out/.test(e.message), "should fail fast, not hang: " + e.message);
    return "failed cleanly as documented: " + String(e.message).slice(0, 90);
  }
});

await R.test("session rotation: 1013 after the subrequest budget, then a fresh transport works", async () => {
  // Free-plan Workers allow 50 subrequests per invocation (= per WebSocket session), so the server
  // drains at 47 and closes with 1013. epoxy-tls 2.1.20 does NOT reconnect by itself (requests then
  // fail with "MuxTaskEnded"); the embedding app must create a new transport. Verify both halves.
  const RealWS = globalThis.WebSocket;
  const closes = [];
  globalThis.WebSocket = class extends RealWS {
    constructor(...a) {
      super(...a);
      this.addEventListener("close", (e) => closes.push(e.code));
    }
  };
  try {
    const e2 = new EpoxyTransport({ wisp: URL_, wisp_v2: false });
    await e2.init();
    let ok = 0;
    let firstFail = null;
    for (let i = 0; i < 60 && firstFail === null; i++) {
      try {
        const res = await withTimeout(e2.request(new URL(`http://httpbin.org/get?seq=${i}`), "GET", null, [], undefined), 30000, "seq");
        await new Response(res.body).arrayBuffer();
        ok++;
      } catch (e) {
        firstFail = i;
      }
    }
    assert(ok >= 45 && ok <= 47, `requests before drain: ${ok}`);
    for (let i = 0; i < 50 && !closes.includes(1013); i++) await sleep(100);
    assert(closes.includes(1013), "server closed the session with 1013, got " + JSON.stringify(closes));
    let after;
    try {
      await e2.request(new URL("http://httpbin.org/get"), "GET", null, [], undefined);
      after = "reconnected by itself";
    } catch (e) {
      after = /MuxTaskEnded/.test(String(e.message)) ? "MuxTaskEnded (no auto-reconnect)" : String(e.message).slice(0, 60);
    }
    const e3 = new EpoxyTransport({ wisp: URL_, wisp_v2: false });
    await e3.init();
    const res = await withTimeout(e3.request(new URL("http://httpbin.org/get?fresh=1"), "GET", null, [], undefined), 30000, "fresh");
    await new Response(res.body).arrayBuffer();
    eq(res.status, 200, "fresh transport after rotation");
    return `${ok} ok, drain at #${firstFail}, WS 1013; old transport afterwards: ${after}; new transport: 200`;
  } finally {
    globalThis.WebSocket = RealWS;
  }
}, { skip: QUICK });

process.exit(R.done() ? 1 : 0);
