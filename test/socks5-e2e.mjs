// SOCKS5 fallback tests: a direct connect() is always tried first; only a rejected one is retried
// through SOCKS5_URL. Needs the Worker started with `node run.mjs dev-socks5` (local only: the
// proxy runs in this process on 127.0.0.1).
//
// Usage: WISP_URL=wss://localhost:8787/ node socks5-e2e.mjs [--only=name]
//
// Locally connect() is not restricted, so a rejection is produced on purpose: REJECT_HOST (default
// localtest.me, a public name that resolves to 127.0.0.1) on a closed port is refused by the OS,
// which the Worker maps to 0x44. The test proxy then serves that hostname itself as an echo.
import net from "node:net";
import tls from "node:tls";
import crypto from "node:crypto";
import { WispSession, T, runner, assert, eq } from "./wisp-client.mjs";
import { startProxy, PROXY } from "./socks5-proxy.mjs";

const URL_ = process.env.WISP_URL || "wss://localhost:8787/";
const REJECT_HOST = process.env.REJECT_HOST || "localtest.me";
const R = runner("socks5-e2e");
const hex = (n) => (n == null ? "none" : "0x" + n.toString(16).padStart(2, "0"));

async function closedPort() {
  const srv = net.createServer();
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const { port } = srv.address();
  await new Promise((r) => srv.close(r));
  return port;
}

/** Collects `n` DATA bytes from a stream (or fewer if it closes or times out). */
async function readBytes(s, sid, n, ms = 15000) {
  const parts = [];
  let got = 0;
  const deadline = Date.now() + ms;
  while (got < n) {
    const p = await s.next(sid, Math.max(1, deadline - Date.now()));
    if (!p || p.type === T.CLOSE) break;
    if (p.type === T.DATA) {
      parts.push(Buffer.from(p.payload));
      got += p.payload.length;
    }
  }
  return Buffer.concat(parts);
}

const proxy = await startProxy();
const st = proxy.state;
console.log(`socks5-e2e against ${URL_} (proxy ${PROXY.host}:${PROXY.port}, reject host ${REJECT_HOST})\n`);

await R.test("direct first: raw TCP echo (tcpbin.com:4242) never touches the proxy", async () => {
  const before = st.log.length;
  const s = await WispSession.open(URL_);
  s.connect(1, "tcpbin.com", 4242);
  await s.send(1, "wisp-rs socks5 direct\n");
  const back = await readBytes(s, 1, 10);
  s.end();
  assert(back.length > 0, `no echo (stream closed ${hex(s.stream(1).closed)})`);
  eq(st.log.length, before, "proxy CONNECTs");
});

await R.test("direct first: TLS to www.google.com:443 never touches the proxy", async () => {
  const before = st.log.length;
  const s = await WispSession.open(URL_);
  s.connect(1, "www.google.com", 443);
  const sock = tls.connect({ socket: s.duplex(1), servername: "www.google.com", ALPNProtocols: ["http/1.1"] });
  await new Promise((res, rej) => {
    sock.once("secureConnect", res);
    sock.once("error", rej);
    setTimeout(() => rej(new Error("TLS handshake timeout")), 15000);
  });
  sock.destroy();
  s.end();
  eq(st.log.length, before, "proxy CONNECTs");
});

await R.test("rejected direct connect falls back through SOCKS5 (auth, hostname CONNECT, byte-exact)", async () => {
  const port = await closedPort();
  st.echoHosts.add(REJECT_HOST);
  const before = st.log.length;
  const s = await WispSession.open(URL_);
  s.connect(1, REJECT_HOST, port);
  const payload = crypto.randomBytes(256 * 1024);
  const sent = s.send(1, payload);
  const back = await readBytes(s, 1, payload.length, 20000);
  await sent;
  s.end();
  const entry = st.log[before];
  assert(entry, `proxy saw no CONNECT (stream closed ${hex(s.stream(1).closed)})`);
  eq(entry.host, REJECT_HOST, "CONNECT host");
  eq(entry.port, port, "CONNECT port");
  eq(entry.atyp, 3, "ATYP (hostname sent to the proxy)");
  eq(entry.user, PROXY.user, "username");
  eq(back.length, payload.length, "echoed bytes");
  assert(back.equals(payload), "echo is byte-exact");
  return `${payload.length} bytes echoed via proxy`;
});

await R.test("after a rejection, later streams to that host skip the direct attempt", async () => {
  // A local server that a direct connect() to REJECT_HOST would reach. If the session still tried
  // direct first, this stream would land here instead of at the proxy.
  const direct = net.createServer((c) => c.end("DIRECT\n"));
  await new Promise((r) => direct.listen(0, "127.0.0.1", r));
  const openPort = direct.address().port;
  st.echoHosts.add(REJECT_HOST);
  const before = st.log.length;
  try {
    const s = await WispSession.open(URL_);
    s.connect(1, REJECT_HOST, await closedPort()); // rejected directly -> proxy, host remembered
    await s.send(1, "one\n");
    eq((await readBytes(s, 1, 4)).toString(), "one\n", "first stream echo via proxy");
    s.connect(3, REJECT_HOST, openPort); // would connect directly, but goes to the proxy now
    await s.send(3, "two\n");
    eq((await readBytes(s, 3, 4)).toString(), "two\n", "second stream echo via proxy");
    s.end();
    eq(st.log.length - before, 2, "proxy CONNECTs");
    eq(st.log[before + 1].port, openPort, "second CONNECT port");
  } finally {
    direct.close();
  }
});

await R.test("proxy login rejected -> CLOSE 0x03", async () => {
  const port = await closedPort();
  st.rejectAuth = true;
  const fails = st.authFails;
  try {
    const s = await WispSession.open(URL_);
    s.connect(1, REJECT_HOST, port);
    eq(await s.waitClose(1, 15000), 0x03, "close reason");
    s.end();
    eq(st.authFails, fails + 1, "proxy saw one failed login");
  } finally {
    st.rejectAuth = false;
  }
});

await R.test("proxy REP 0x05 (refused) -> CLOSE 0x44", async () => {
  const port = await closedPort();
  st.reply = 0x05;
  try {
    const s = await WispSession.open(URL_);
    s.connect(1, REJECT_HOST, port);
    eq(await s.waitClose(1, 15000), 0x44, "close reason");
    s.end();
  } finally {
    st.reply = 0;
  }
});

await R.test("policy-blocked destinations never reach the proxy (0x48)", async () => {
  const before = st.log.length;
  const s = await WispSession.open(URL_);
  s.connect(1, "10.0.0.1", 80);
  s.connect(3, "localhost", 4242);
  eq(await s.waitClose(1, 5000), 0x48, "10.0.0.1:80");
  eq(await s.waitClose(3, 5000), 0x48, "localhost:4242");
  s.end();
  eq(st.log.length, before, "proxy CONNECTs");
});

await proxy.close();
process.exit(R.done() ? 1 : 0);
