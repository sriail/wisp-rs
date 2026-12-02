// End-to-end matrix for the EXPERIMENTAL /fetch fallback: the real epoxy-transport 3.0.2
// (epoxy-tls 2.1.20) wrapped by client/hybrid-transport.mjs, against a deployed Worker.
// Usage: WISP_URL=wss://<preview>/ node hybrid-e2e.mjs        (prints a markdown table)
import crypto from "node:crypto";
import EpoxyTransport from "@mercuryworkshop/epoxy-transport";
import HybridTransport from "../client/hybrid-transport.mjs";

const URL_ = process.env.WISP_URL;
if (!URL_) {
  console.error("set WISP_URL");
  process.exit(2);
}
// epoxy-tls converts bodies with `new Request("", …)`, which needs a base URL outside browsers.
const NodeRequest = globalThis.Request;
globalThis.Request = class extends NodeRequest {
  constructor(i, o) {
    super(i === "" ? "http://localhost/" : i, o);
  }
};

async function transport() {
  const inner = new EpoxyTransport({ wisp: URL_, wisp_v2: false });
  const t = new HybridTransport({ wisp: URL_, inner });
  await t.init();
  return t;
}
const withTimeout = (p, ms) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error(`timeout ${ms} ms`)), ms))]);
const get = (r, n) => r.headers.filter(([k]) => k.toLowerCase() === n).map(([, v]) => v);
const text = async (r) => (r.body ? await new Response(r.body).text() : "");

const rows = [];
async function row(name, expectRoute, fn) {
  const t = await transport();
  const t0 = Date.now();
  let ok = false;
  let note = "";
  try {
    note = (await withTimeout(fn(t), 120000)) ?? "";
    const route = t.lastRoute ?? "none";
    if (expectRoute && route !== expectRoute) throw new Error(`served via ${route}, expected ${expectRoute}`);
    ok = true;
  } catch (e) {
    note = String(e?.message ?? e).replace(/\s+/g, " ").slice(0, 160);
  }
  rows.push({ name, ok, route: t.lastRoute ?? "—", fallbacks: t.stats.fallbacks, ms: Date.now() - t0, note });
  console.error(`${ok ? "PASS" : "FAIL"} ${name} — ${note}`);
}
const assert = (c, m) => {
  if (!c) throw new Error(m);
};

await row("GET non-Cloudflare HTTPS (www.google.com) stays on Wisp", "wisp", async (t) => {
  const r = await t.request(new URL("https://www.google.com/"), "GET", null, [], undefined);
  await text(r);
  assert(r.status === 200, "status " + r.status);
  assert(t.stats.fallbacks === 0, "fell back");
  return "200 via Wisp";
});

await row("GET Cloudflare-hosted (example.com) falls back", "fetch", async (t) => {
  const r = await t.request(new URL("https://example.com/"), "GET", null, [], undefined);
  const body = await text(r);
  assert(r.status === 200 && /Example Domain/.test(body), "status " + r.status);
  assert(t.cache.route("example.com") === "fetch", "route not cached after success");
  const r2 = await t.request(new URL("https://example.com/"), "GET", null, [], undefined);
  await text(r2);
  assert(t.stats.wisp === 0 && t.stats.fetch === 2, "second request did not use the cached route");
  return "200, cached; 2nd request skipped Wisp";
});

await row("3xx redirect is returned, not followed (cloudflare.com → 301)", "fetch", async (t) => {
  const r = await t.request(new URL("https://cloudflare.com/"), "GET", null, [], undefined);
  await text(r);
  assert(r.status === 301, "status " + r.status);
  assert(get(r, "location")[0] === "https://www.cloudflare.com/", "location " + get(r, "location"));
  return `301 ${r.statusText}, location ${get(r, "location")[0]}`;
});

await row("Multiple Set-Cookie headers stay separate", "fetch", async (t) => {
  const r = await t.request(new URL("https://postman-echo.com/response-headers?Set-Cookie=a%3D1&Set-Cookie=b%3D2%2C%20c"), "GET", null, [], undefined);
  await text(r);
  const cookies = get(r, "set-cookie");
  assert(cookies.includes("a=1") && cookies.includes("b=2, c"), JSON.stringify(cookies).slice(0, 120));
  return `${cookies.length} separate set-cookie entries incl. "a=1", "b=2, c"`;
});

await row("gzip response is decoded once, no stale Content-Encoding", "fetch", async (t) => {
  const r = await t.request(new URL("https://postman-echo.com/gzip"), "GET", null, [["accept-encoding", "gzip"]], undefined);
  const body = await text(r);
  assert(get(r, "content-encoding").length === 0, "content-encoding still present");
  assert(get(r, "content-length").length === 0, "stale content-length");
  assert(JSON.parse(body).gzipped === true, "body not plain JSON");
  return "plain JSON body, gzipped:true";
});

await row("POST with a body to a Cloudflare-hosted site", "fetch", async (t) => {
  const payload = "hello-cf-" + crypto.randomBytes(8).toString("hex");
  const r = await t.request(new URL("https://postman-echo.com/post"), "POST", new TextEncoder().encode(payload), [["content-type", "text/plain"]], undefined);
  const j = JSON.parse(await text(r));
  assert(r.status === 200 && j.data === payload, `echo ${JSON.stringify(j.data)}`);
  return "body echoed intact";
});

await row("HEAD", "fetch", async (t) => {
  const r = await t.request(new URL("https://example.com/"), "HEAD", null, [], undefined);
  const body = await text(r);
  assert(r.status === 200 && body.length === 0, `status ${r.status}, ${body.length} body bytes`);
  return "200, empty body";
});

await row("204 No Content", "fetch", async (t) => {
  const r = await t.request(new URL("https://postman-echo.com/status/204"), "GET", null, [], undefined);
  const body = await text(r);
  assert(r.status === 204 && body.length === 0, `status ${r.status}`);
  return `204 ${r.statusText}, empty body`;
});

await row("304 Not Modified", "fetch", async (t) => {
  const r = await t.request(new URL("https://postman-echo.com/status/304"), "GET", null, [], undefined);
  const body = await text(r);
  assert(r.status === 304 && body.length === 0, `status ${r.status}`);
  return `304 ${r.statusText}, empty body`;
});

await row("Dead host / DNS failure errors normally and is not cached", null, async (t) => {
  const host = "this-host-does-not-exist-wisp-9f3k.com";
  let threw = false;
  try {
    await t.request(new URL(`https://${host}/`), "GET", null, [], undefined);
  } catch (e) {
    threw = true;
    var msg = String(e.message);
  }
  assert(threw, "did not error");
  assert(t.cache.route(host) === "wisp", "dead host was cached");
  t.lastRoute = "none";
  return "rejected: " + msg.replace(/\s+/g, " ").slice(-90);
});

await row("Large response streams (tens of MB, Cloudflare-hosted)", "fetch", async (t) => {
  // speed.cloudflare.com rate-limits (429) after a few large downloads from one IP; the npm
  // registry (also Cloudflare-hosted) is the fallback source.
  const sources = [
    [`https://speed.cloudflare.com/__down?bytes=25000000`, 25_000_000],
    [`https://registry.npmjs.org/@next/swc-linux-x64-gnu/-/swc-linux-x64-gnu-14.2.15.tgz`, 41_910_562],
  ];
  let r, n, url, t0, tHeaders;
  const tried = [];
  for ([url, n] of sources) {
    t0 = Date.now();
    r = await t.request(new URL(url), "GET", null, [], undefined);
    tHeaders = Date.now() - t0;
    if (r.status === 200) break;
    tried.push(`${new URL(url).host} → ${r.status}`);
    await text(r);
  }
  assert(r.status === 200, `upstream status ${r.status} (${tried.join(", ")})`);
  const reader = r.body.getReader();
  let bytes = 0;
  let tFirst = null;
  let chunks = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (tFirst === null) tFirst = Date.now() - t0;
    bytes += value.length;
    chunks++;
  }
  const total = Date.now() - t0;
  if (n !== null) assert(bytes === n, `got ${bytes} bytes`);
  assert(bytes > 20_000_000, `only ${bytes} bytes`);
  assert(chunks > 10 && tFirst < total / 2, `not streamed (first byte ${tFirst} ms of ${total} ms, ${chunks} chunks)`);
  const src = new URL(url).host + (tried.length ? ` (after ${tried.join(", ")})` : "");
  return `${src}: ${bytes} bytes in ${chunks} chunks; headers ${tHeaders} ms, first byte ${tFirst} ms, done ${total} ms`;
});

await row("Session drained (1013) → epoxy reconnected, request stays on Wisp", "wisp", async (t) => {
  // 47 plain-HTTP requests use up the session's subrequest budget; the server closes with 1013 and
  // epoxy alone would fail every later request with MuxTaskEnded.
  for (let i = 0; i < 47; i++) {
    const r = await t.request(new URL(`http://httpbin.org/get?i=${i}`), "GET", null, [], undefined);
    await text(r);
  }
  await new Promise((r) => setTimeout(r, 4000)); // drain grace + 1013 close
  const r = await t.request(new URL("https://www.google.com/generate_204"), "GET", null, [], undefined);
  await text(r);
  assert(r.status === 204, "status " + r.status);
  assert(t.stats.reconnects >= 1, "no reconnect happened");
  assert(t.stats.fallbacks === 0, "fell back instead of reconnecting");
  return `reconnects ${t.stats.reconnects}, ${t.stats.wisp} requests on Wisp, no fallback`;
});

console.log("\n| # | Case | Result | Route | Time | Detail |\n|---|---|---|---|---|---|");
rows.forEach((r, i) =>
  console.log(`| ${i + 1} | ${r.name} | ${r.ok ? "✅ pass" : "❌ fail"} | ${r.route} | ${r.ms} ms | ${r.note.replace(/\|/g, "\\|")} |`),
);
process.exit(rows.every((r) => r.ok) ? 0 : 1);
