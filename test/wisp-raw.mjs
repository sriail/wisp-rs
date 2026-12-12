// Byte-level Wisp v1 conformance tests against the wisp-rs Worker (PORTING.md §8).
// Usage: WISP_URL=wss://host/ [WISP_MODE=local|prod] node wisp-raw.mjs [--quick] [--only=name]
import tls from "node:tls";
import crypto from "node:crypto";
import { WispSession, T, packet, connectPayload, sleep, runner, assert, eq } from "./wisp-client.mjs";

const URL_ = process.env.WISP_URL || "wss://localhost:8787/";
const MODE = process.env.WISP_MODE || "local";
const QUICK = process.argv.includes("--quick");
const HTTP_HOST = process.env.HTTP_HOST || "httpbin.org";
const BIG_HTTP = { host: "ping.online.net", path: "/10Mo.dat", size: 10_000_000 };
const ECHO = { host: "tcpbin.com", port: 4242 };
const R = runner("wisp-raw");
const hex = (n) => (n == null ? "none" : "0x" + n.toString(16).padStart(2, "0"));

const get = (path, host = HTTP_HOST, extra = "") =>
  `GET ${path} HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: wisp-rs-test\r\nAccept: */*\r\n${extra}\r\n`;

console.log(`wisp-raw against ${URL_} (mode=${MODE})\n`);

await R.test("1 handshake: first message is CONTINUE(0, 128)", async () => {
  const s = await WispSession.open(URL_);
  s.end();
  eq(Buffer.from(s.first).toString("hex"), "030000000080000000", "first message bytes");
});

await R.test("3 UDP CONNECT -> one CLOSE 0x48, then silence", async () => {
  const s = await WispSession.open(URL_);
  s.connect(9, "1.1.1.1", 53, 0x02);
  eq(await s.waitClose(9, 5000), 0x48, "close reason");
  s.raw(packet(T.DATA, 9, new Uint8Array([1, 2, 3])));
  await sleep(800);
  const st = s.stream(9);
  eq(st.packets.length, 1, "packets for sid 9");
  eq(st.dataPackets || 0, 0, "data packets for sid 9");
  s.end();
});

await R.test("malformed CONNECTs -> 0x41", async () => {
  const s = await WispSession.open(URL_);
  s.raw(packet(T.CONNECT, 21, new Uint8Array([1, 80]))); // too short
  s.connect(22, "example.com", 0); // port 0
  s.connect(23, "bad host", 80); // whitespace
  s.connect(24, "example.com", 80, 0x07); // unknown stream type
  s.raw(packet(T.CONNECT, 25, connectPayload(new Uint8Array([0xff, 0xfe]), 80))); // not UTF-8
  s.connect(26, "a".repeat(254), 80); // > 253 bytes
  for (const sid of [21, 22, 23, 24, 25, 26]) eq(await s.waitClose(sid, 5000), 0x41, `sid ${sid}`);
  s.end();
});

await R.test("4 policy blocks -> 0x48 (port 25, private, loopback, metadata)", async () => {
  const s = await WispSession.open(URL_);
  const cases = [
    [31, "example.com", 25],
    [32, "10.0.0.1", 80],
    [33, "localhost", 80],
    [34, "169.254.169.254", 80],
    [35, "[::1]", 443],
    [36, "foo.internal", 8080],
  ];
  for (const [sid, h, p] of cases) s.connect(sid, h, p);
  for (const [sid, h, p] of cases) eq(await s.waitClose(sid, 5000), 0x48, `${h}:${p}`);
  s.end();
});

await R.test("5 unknown type 0x05 and short frames are ignored", async () => {
  const s = await WispSession.open(URL_);
  s.raw(packet(0x05, 0, new Uint8Array([2, 0, 0, 0]))); // looks like a v2 INFO
  s.raw(new Uint8Array([1, 2, 3]));
  s.raw(packet(T.CONTINUE, 0, new Uint8Array([0, 0, 0, 0])));
  await sleep(300);
  eq(s.closeInfo, null, "websocket still open");
  eq(s.allPackets.length, 0, "no replies");
  s.connect(1, HTTP_HOST, 80);
  await s.send(1, get("/get", HTTP_HOST, "Connection: close\r\n"));
  const r = await s.readHttp(1);
  eq(r.status, 200, "status after ignored frames");
  s.end();
});

await R.test("6 text frame -> WebSocket close 1003", async () => {
  const s = await WispSession.open(URL_);
  s.ws.send("hello");
  const c = await Promise.race([s.wsClosed, sleep(5000).then(() => null)]);
  assert(c, "websocket did not close");
  eq(c.code, 1003, "close code");
});

await R.test("7 duplicate CONNECT id is ignored (live stream undisturbed)", async () => {
  const s = await WispSession.open(URL_);
  s.connect(1, HTTP_HOST, 80);
  s.connect(1, HTTP_HOST, 80);
  await s.send(1, get("/get"));
  const r = await s.readHttp(1);
  eq(r.status, 200, "status");
  eq(s.stream(1).closed, null, "stream not closed");
  s.end();
});

await R.test("8/4 plain HTTP: chunked framing, keep-alive, two requests on one stream", async () => {
  const s = await WispSession.open(URL_);
  s.connect(1, HTTP_HOST, 80);
  await s.send(1, get("/get?n=1"));
  const a = await s.readHttp(1);
  eq(a.status, 200, "first status");
  assert(a.get("transfer-encoding").includes("chunked"), "first response is chunked");
  eq(a.get("content-length").length, 0, "no content-length on chunked response");
  const ja = JSON.parse(a.body.toString());
  eq(ja.args.n, "1", "echoed query 1");
  // Host header must come from CONNECT, not from the client's Host header.
  await s.send(1, get("/get?n=2", "spoofed.invalid"));
  const b = await s.readHttp(1);
  eq(b.status, 200, "second status");
  const jb = JSON.parse(b.body.toString());
  eq(jb.args.n, "2", "echoed query 2");
  eq(jb.headers.Host, HTTP_HOST, "upstream Host comes from CONNECT");
  eq(s.stream(1).closed, null, "stream still open (keep-alive)");
  // HEAD keeps Content-Length and has no body; POST with body; Set-Cookie stays separate.
  await s.send(1, `HEAD /get HTTP/1.1\r\nHost: x\r\n\r\n`);
  const h = await s.readHttp(1, { head: true });
  eq(h.status, 200, "HEAD status");
  const body = "x".repeat(70_000);
  await s.send(1, `POST /post HTTP/1.1\r\nHost: x\r\nContent-Type: text/plain\r\nContent-Length: ${body.length}\r\nExpect: 100-continue\r\n\r\n`);
  const cont = await s.readHttp(1, { head: true });
  eq(cont.status, 100, "100 Continue");
  await s.send(1, body);
  const p = await s.readHttp(1);
  eq(p.status, 200, "POST status");
  eq(JSON.parse(p.body.toString()).data.length, body.length, "POST body length echoed");
  await s.send(1, `POST /post HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n`);
  const pc = await s.readHttp(1);
  eq(JSON.parse(pc.body.toString()).data, "hello world", "chunked request body decoded");
  await s.send(1, get("/cookies/set?a=1&b=2"));
  const c = await s.readHttp(1);
  eq(c.status, 302, "redirect is not followed");
  eq(c.get("set-cookie").length, 2, "two separate set-cookie headers");
  await s.send(1, get("/gzip"));
  const g = await s.readHttp(1);
  eq(g.get("content-encoding").length, 0, "no stale content-encoding");
  eq(JSON.parse(g.body.toString()).gzipped, true, "decoded gzip body");
  await s.send(1, get("/status/204"));
  eq((await s.readHttp(1)).status, 204, "204");
  await s.send(1, get("/get", HTTP_HOST, "Connection: close\r\n"));
  eq((await s.readHttp(1)).status, 200, "last status");
  eq(await s.waitClose(1, 5000), 0x02, "Connection: close -> CLOSE 0x02");
  s.end();
  return "GET, Host-spoof, HEAD, POST+Expect, chunked POST, cookies, gzip, 204, close";
});

await R.test("TLS passthrough on 443 to a non-Cloudflare host (www.google.com)", async () => {
  const s = await WispSession.open(URL_);
  s.connect(1, "www.google.com", 443);
  const sock = tls.connect({ socket: s.duplex(1), servername: "www.google.com", ALPNProtocols: ["http/1.1"] });
  await new Promise((res, rej) => { sock.once("secureConnect", res); sock.once("error", rej); setTimeout(() => rej(new Error("TLS handshake timeout")), 15000); });
  sock.write("GET / HTTP/1.1\r\nHost: www.google.com\r\nConnection: close\r\n\r\n");
  let got = "";
  await new Promise((res, rej) => { sock.on("data", (d) => (got += d)); sock.on("end", res); sock.on("close", res); sock.on("error", rej); setTimeout(res, 15000); });
  assert(/^HTTP\/1\.1 (200|301|302)/.test(got), "HTTPS response: " + got.slice(0, 40));
  s.end();
  return got.split("\r\n")[0];
});

await R.test("TLS to a Cloudflare-fronted host (www.cloudflare.com)", async () => {
  const s = await WispSession.open(URL_);
  s.connect(1, "www.cloudflare.com", 443);
  const sock = tls.connect({ socket: s.duplex(1), servername: "www.cloudflare.com" });
  const outcome = await new Promise((res) => {
    sock.once("secureConnect", () => res("connected"));
    sock.once("error", () => res("error"));
    sock.once("close", () => res("closed"));
    setTimeout(() => res("timeout"), 20000);
  });
  const reason = s.stream(1).closed;
  s.end();
  if (process.env.WISP_SOCKS5) {
    // The Worker has SOCKS5_URL set: the rejected direct connect is retried through the proxy.
    eq(outcome, "connected", "TLS via SOCKS5 fallback");
    return "connected via SOCKS5 fallback";
  }
  if (MODE === "prod") {
    assert(outcome !== "connected", "expected Cloudflare-fronted TLS to fail in production");
    assert([0x48, 0x44, 0x42, 0x03].includes(reason), "mapped close reason, got " + hex(reason));
    return `failed as documented, CLOSE ${hex(reason)}`;
  }
  return `local dev: ${outcome} (production is expected to fail with 0x48/0x44)`;
});

await R.test("9 client CLOSE mid-download: fetch aborted, no echoed CLOSE, token freed", async () => {
  const s = await WispSession.open(URL_);
  s.connect(1, BIG_HTTP.host, 80);
  await s.send(1, get(BIG_HTTP.path, BIG_HTTP.host));
  const st = s.stream(1);
  const t0 = Date.now();
  while ((st.dataBytes || 0) < 64 * 1024 && Date.now() - t0 < 20000) await s.next(1, 1000);
  assert((st.dataBytes || 0) >= 64 * 1024, "download started");
  s.close(1, 0x02);
  await sleep(2000);
  eq(st.closeCount, 0, "server must not echo CLOSE");
  // The freed head/token must serve new work. Open 6 more fetch streams at once.
  const sids = [2, 3, 4, 5, 6, 7];
  for (const sid of sids) {
    s.connect(sid, HTTP_HOST, 80);
    await s.send(sid, get("/get", HTTP_HOST, "Connection: close\r\n"));
  }
  for (const sid of sids) eq((await s.readHttp(sid, { ms: 30000 })).status, 200, `stream ${sid}`);
  s.end();
});

await R.test("11 large raw-TCP upload+echo: CONTINUE keeps flowing, no overrun, never > 128", async () => {
  // tcpbin.com:4242 is a line echo that is not byte-exact (it drops a byte per line), so this
  // test checks flow control; byte-exactness is covered by the TLS passthrough download below.
  const s = await WispSession.open(URL_);
  const total = QUICK ? 2 * 1024 * 1024 : 12 * 1024 * 1024;
  s.connect(1, ECHO.host, ECHO.port);
  const st = s.stream(1);
  let received = 0;
  st.ondata = (b) => { if (b) received += b.length; };
  const line = Buffer.from(crypto.randomBytes(8192).toString("hex").slice(0, 16383) + "\n");
  const t0 = Date.now();
  for (let sent = 0; sent < total; sent += line.length) {
    if (!(await s.send(1, line))) throw new Error(`send failed at ${sent} (close ${hex(st.closed)})`);
  }
  const deadline = Date.now() + 60000;
  while (received < total * 0.99 && Date.now() < deadline && st.closed === null) await sleep(200);
  const secs = (Date.now() - t0) / 1000;
  if (received < total * 0.99 && st.closed === 0x49 && MODE === "prod") {
    const c = await Promise.race([s.wsClosed, sleep(10000).then(() => null)]);
    eq(c?.code, 1013, "drain closes the WebSocket with 1013");
    return `drained by the CPU budget after ${(received / 1048576).toFixed(1)} MiB (expected on Free plan)`;
  }
  eq(st.closed, null, "stream not closed (no window overrun)");
  assert(received >= total * 0.99, `echo returned ${received}/${total}`);
  const n = st.continues.length;
  assert(n >= Math.floor(total / 16384 / 128), `enough CONTINUEs (${n})`);
  assert(Math.max(...st.continues) <= 128, "never advertises more than the buffer");
  s.end();
  return `${(total / 1048576).toFixed(0)} MiB up + echo in ${secs.toFixed(1)} s, ${n} CONTINUEs (max ${Math.max(...st.continues)})`;
});

await R.test("11b 10 MiB HTTPS download through raw passthrough (byte-exact via TLS)", async () => {
  const s = await WispSession.open(URL_);
  s.connect(1, "proof.ovh.net", 443);
  const sock = tls.connect({ socket: s.duplex(1), servername: "proof.ovh.net", ALPNProtocols: ["http/1.1"] });
  await new Promise((res, rej) => { sock.once("secureConnect", res); sock.once("error", rej); setTimeout(() => rej(new Error("TLS handshake timeout")), 15000); });
  const t0 = Date.now();
  sock.write("GET /files/10Mb.dat HTTP/1.1\r\nHost: proof.ovh.net\r\nConnection: close\r\n\r\n");
  let bytes = 0;
  let head = "";
  await new Promise((res, rej) => {
    sock.on("data", (d) => { if (!head.includes("\r\n\r\n")) head += d.toString("latin1"); bytes += d.length; });
    sock.on("end", res); sock.on("close", res); sock.on("error", rej);
    setTimeout(() => rej(new Error("download timeout")), 120000);
  });
  const secs = (Date.now() - t0) / 1000;
  if (MODE === "prod" && s.stream(1).closed === 0x49) return `drained by the CPU budget after ${(bytes / 1048576).toFixed(1)} MiB (expected on Free plan)`;
  assert(/^HTTP\/1\.1 200/.test(head), "status: " + head.slice(0, 30));
  const len = Number(/content-length: *(\d+)/i.exec(head)?.[1]);
  const headLen = head.indexOf("\r\n\r\n") + 4;
  eq(bytes - headLen, len, "body bytes == Content-Length");
  s.end();
  return `${(len / 1048576).toFixed(0)} MiB in ${secs.toFixed(1)} s`;
}, { skip: QUICK });

await R.test("7b three raw TCP streams with CONNECT_HEADS=2: third waits, then runs", async () => {
  const s = await WispSession.open(URL_);
  for (const sid of [1, 2, 3]) s.connect(sid, ECHO.host, ECHO.port);
  for (const sid of [1, 2, 3]) await s.send(sid, `ping-${sid}\n`);
  const echo = async (sid, ms) => {
    const st = s.stream(sid);
    const t0 = Date.now();
    while (!(st.dataBytes > 0) && Date.now() - t0 < ms) if (!(await s.next(sid, ms - (Date.now() - t0)))) break;
    return st.dataBytes > 0;
  };
  assert(await echo(1, 10000), "stream 1 echoes");
  assert(await echo(2, 10000), "stream 2 echoes");
  assert(!(await echo(3, 3000)), "stream 3 must still be queued");
  s.close(1);
  assert(await echo(3, 10000), "stream 3 runs once a connect head frees up");
  s.end();
});

await R.test("10/4 subrequest drain: 47 requests on one stream, then 0x49 and WS close 1013", async () => {
  const s = await WispSession.open(URL_);
  s.connect(1, HTTP_HOST, 80);
  for (let i = 1; i <= 46; i++) {
    await s.send(1, get(`/get?i=${i}`));
    eq((await s.readHttp(1, { ms: 30000 })).status, 200, `request ${i}`);
  }
  // 46 used: a new CONNECT is still admitted (we cancel it before it costs anything).
  s.connect(2, HTTP_HOST, 80);
  await sleep(300);
  eq(s.stream(2).closed, null, "CONNECT admitted at 46 subrequests");
  s.close(2);
  await s.send(1, get(`/get?i=47`));
  eq((await s.readHttp(1, { ms: 30000 })).status, 200, "request 47");
  s.connect(3, HTTP_HOST, 80);
  eq(await s.waitClose(3, 5000), 0x49, "new CONNECT while draining");
  eq(await s.waitClose(1, 10000), 0x49, "active stream closed after grace");
  const c = await Promise.race([s.wsClosed, sleep(10000).then(() => null)]);
  assert(c, "websocket closed");
  eq(c.code, 1013, "WS close code");
  return `close reason "${c.reason}"`;
}, { skip: QUICK });

await R.test("12 non-slash path and non-TLS scheme get no upgrade", async () => {
  const base = new URL(URL_);
  const tryOpen = (u) =>
    new Promise((res) => {
      let ws;
      try { ws = new WebSocket(u); } catch { return res("throw"); }
      ws.onopen = () => { ws.close(); res("open"); };
      ws.onerror = () => res("error");
      setTimeout(() => res("timeout"), 8000);
    });
  const noSlash = new URL(base); noSlash.pathname = "/wisp";
  eq(await tryOpen(noSlash.href), "error", "no trailing slash");
  const hostPort = new URL(base); hostPort.pathname = "/example.com:80";
  eq(await tryOpen(hostPort.href), "error", "wsproxy-style path");
  const plain = new URL(base); plain.protocol = "ws:";
  const r = await tryOpen(plain.href);
  assert(r !== "open", "ws:// must not upgrade, got " + r);
});

process.exit(R.done() ? 1 : 0);
