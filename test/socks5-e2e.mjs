// End-to-end tests for the optional SOCKS5 upstream (SOCKS5_URL and friends).
//
//   node socks5-e2e.mjs              local: starts a SOCKS5 test server on 127.0.0.1 and
//                                    `wrangler dev` on :8788 with SOCKS5_MODE=always (local workerd
//                                    never refuses Cloudflare IPs, so fallback can't trigger there)
//   WISP_URL=wss://<worker>/ node socks5-e2e.mjs
//                                    remote: the Worker must already have SOCKS5_URL (and
//                                    credentials) set; checks that Cloudflare-fronted hosts work
//
// Options: --only=<text>
import { spawn, spawnSync } from "node:child_process";
import { homedir } from "node:os";
import path from "node:path";
import tls from "node:tls";
import { fileURLToPath } from "node:url";
import EpoxyTransport from "@mercuryworkshop/epoxy-transport";
import { runner, assert, eq, sleep, WispSession } from "./wisp-client.mjs";
import { startSocks5 } from "./socks5-server.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const REMOTE = process.env.WISP_URL || null;
const R = runner("socks5-e2e");
const hex = (n) => (n == null ? "none" : "0x" + n.toString(16).padStart(2, "0"));

// epoxy-tls builds bodies with `new Request("")`; give Node a base URL (test shim only).
const NodeRequest = globalThis.Request;
globalThis.Request = class extends NodeRequest {
  constructor(input, init) {
    super(input === "" ? "http://localhost/" : input, init);
  }
};

// Throwaway credentials for the local test proxy only.
const USER = "wisp-test";
const PASS = "local-test-only";
let proxy = null;
let dev = null;
let URL_ = REMOTE;

if (!REMOTE) {
  proxy = await startSocks5({
    username: USER,
    password: PASS,
    deny: (host) => (host === "refused.example" ? 0x05 : host === "ruleset.example" ? 0x02 : host === "nxdomain.example" ? 0x04 : 0),
  });
  console.log(`SOCKS5 test proxy on 127.0.0.1:${proxy.port}`);
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0"; // wrangler's self-signed local certificate only
  const wrangler = path.join(here, "node_modules", ".bin", process.platform === "win32" ? "wrangler.cmd" : "wrangler");
  const sep = process.platform === "win32" ? ";" : ":";
  dev = spawn(
    wrangler,
    [
      "dev", "--local-protocol", "https", "--port", "8788", "--inspector-port", "9330",
      "--var", "DEBUG_STATS:1", "--var", "CPU_UNITS_SOFT:100000000",
      "--var", `SOCKS5_URL:socks5h://127.0.0.1:${proxy.port}`,
      "--var", `SOCKS5_USERNAME:${USER}`, "--var", `SOCKS5_PASSWORD:${PASS}`,
      "--var", "SOCKS5_MODE:always",
    ],
    {
      cwd: path.resolve(here, ".."),
      env: { ...process.env, PATH: [path.join(homedir(), ".cargo", "bin"), process.env.PATH].join(sep) },
      shell: process.platform === "win32",
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  let out = "";
  const ready = new Promise((resolve, reject) => {
    const on = (d) => {
      out += d;
      if (/Ready on/i.test(out)) resolve();
    };
    dev.stdout.on("data", on);
    dev.stderr.on("data", on);
    dev.on("exit", (c) => reject(new Error(`wrangler dev exited (${c}):\n${out.slice(-2000)}`)));
  });
  await Promise.race([ready, sleep(600_000).then(() => { throw new Error("wrangler dev not ready:\n" + out.slice(-2000)); })]);
  // Surface Worker warnings (e.g. "[wisp] socks5: ...") after startup.
  for (const s of [dev.stdout, dev.stderr]) {
    s.on("data", (d) => /\[wisp\]/.test(d) && process.stdout.write("    | " + String(d).trim() + "\n"));
  }
  URL_ = "wss://localhost:8788/";
  await sleep(1000);
}

const stop = () => {
  if (dev && dev.exitCode === null) {
    if (process.platform === "win32") spawnSync("taskkill", ["/pid", String(dev.pid), "/T", "/F"], { stdio: "ignore" });
    else dev.kill();
  }
};

console.log(`socks5-e2e against ${URL_} (${REMOTE ? "remote: Worker must have SOCKS5 configured" : "local, SOCKS5_MODE=always"})\n`);

const epoxy = new EpoxyTransport({ wisp: URL_, wisp_v2: false });
await epoxy.init();
const withTimeout = (p, ms, what) =>
  Promise.race([p, sleep(ms).then(() => { throw new Error(`${what}: timed out after ${ms} ms`); })]);
async function request(url, ms = 30000) {
  const res = await withTimeout(epoxy.request(new URL(url), "GET", null, [], undefined), ms, url);
  const body = Buffer.from(await withTimeout(new Response(res.body).arrayBuffer(), ms, url + " body"));
  return { status: res.status, body };
}
const seen = (host) => proxy?.log.filter((e) => e.host === host) ?? [];

for (const url of ["https://www.cloudflare.com/", "https://discord.com/"]) {
  await R.test(`HTTPS to a Cloudflare-fronted host through the proxy (${new URL(url).host})`, async () => {
    const r = await request(url);
    assert(r.status >= 200 && r.status < 400, "status " + r.status);
    if (proxy) {
      const e = seen(new URL(url).host);
      assert(e.length > 0, "proxy saw no CONNECT for " + new URL(url).host);
      eq(e[0].atyp, 3, "hostname sent unresolved (ATYP 3, socks5h)");
      eq(e[0].auth, "ok", "username/password auth");
      eq(e[0].port, 443, "port");
    }
    return `status ${r.status}, ${r.body.length} bytes`;
  });
}

await R.test("HTTPS to a non-Cloudflare host (www.google.com)", async () => {
  const r = await request("https://www.google.com/");
  assert([200, 301, 302].includes(r.status), "status " + r.status);
  return `status ${r.status}, ${r.body.length} bytes${proxy ? ` (proxied: ${seen("www.google.com").length > 0})` : ""}`;
});

await R.test("plain HTTP stays on the fetch head (not proxied)", async () => {
  const r = await request("http://httpbin.org/get?via=socks5-e2e");
  eq(r.status, 200, "status");
  if (proxy) eq(seen("httpbin.org").length, 0, "httpbin.org CONNECTs at the proxy");
});

await R.test("raw TLS via Wisp to www.cloudflare.com:443", async () => {
  const s = await WispSession.open(URL_);
  s.connect(1, "www.cloudflare.com", 443);
  const sock = tls.connect({ socket: s.duplex(1), servername: "www.cloudflare.com" });
  const outcome = await new Promise((res) => {
    sock.once("secureConnect", () => res("connected"));
    sock.once("error", (e) => res("error: " + e.message));
    setTimeout(() => res("timeout"), 20000);
  });
  sock.destroy();
  s.end();
  eq(outcome, "connected", "TLS handshake");
});

if (proxy) {
  for (const [host, rep, want] of [
    ["refused.example", 0x05, 0x44],
    ["ruleset.example", 0x02, 0x48],
    ["nxdomain.example", 0x04, 0x42],
  ]) {
    await R.test(`proxy reply ${hex(rep)} for ${host} -> CLOSE ${hex(want)}`, async () => {
      const s = await WispSession.open(URL_);
      s.connect(1, host, 443);
      await s.send(1, "x");
      const reason = await s.waitClose(1, 15000);
      s.end();
      eq(reason, want, "close reason");
    });
  }

  await R.test("wrong proxy credentials -> CLOSE 0x03", async () => {
    proxy.creds.password = "something-else";
    try {
      const s = await WispSession.open(URL_);
      s.connect(1, "example.org", 443);
      await s.send(1, "x");
      const reason = await s.waitClose(1, 15000);
      s.end();
      eq(reason, 0x03, "close reason");
      eq(proxy.log.at(-1).auth, "rejected", "proxy saw rejected auth");
    } finally {
      proxy.creds.password = PASS;
    }
  });
}

const failed = R.done();
stop();
await proxy?.close();
process.exit(failed ? 1 : 0);
