// CPU_UNITS_SOFT calibration (PORTING.md §6.11).
//
// Run against a Worker version uploaded with the CPU meter lifted, e.g.
//   npx wrangler versions upload --var CPU_UNITS_SOFT:100000000 --var DEBUG_STATS:1
// and watch `npx wrangler tail` for "exceededCpu" / Error 1102 while this runs:
//   WISP_URL=wss://<preview>.workers.dev/ node calibrate.mjs [runs]
//
// The script mirrors the server's CPU-unit formula on the client (1 per packet each way, +1 per
// 4 KiB, +5 per job start) and reports the unit count at which the platform killed the session.
// Set CPU_UNITS_SOFT to ~60% of the lowest observed value.
import tls from "node:tls";
import { WispSession, sleep } from "./wisp-client.mjs";

const URL_ = process.env.WISP_URL;
if (!URL_) {
  console.error("set WISP_URL");
  process.exit(2);
}
const runs = Number(process.argv[2] || 3);
const units = (len) => 1 + Math.floor(len / 4096);

async function once(run) {
  const s = await WispSession.open(URL_);
  let u = units(9); // the stream-0 CONTINUE
  let bytes = 0;
  const origSend = s.raw.bind(s);
  s.raw = (b) => {
    u += units(b.length);
    origSend(b);
  };
  const origMsg = s._onMessage.bind(s);
  s._onMessage = (d) => {
    if (typeof d !== "string") u += units(d.byteLength);
    origMsg(d);
  };
  let sid = 0;
  const t0 = Date.now();
  let lastReport = 0;
  // Repeated 10 MiB HTTPS downloads through raw passthrough (one subrequest each).
  while (!s.closeInfo && sid < 40) {
    sid++;
    u += 5;
    s.connect(sid, "proof.ovh.net", 443);
    const sock = tls.connect({ socket: s.duplex(sid), servername: "proof.ovh.net" });
    const ok = await new Promise((res) => {
      sock.once("secureConnect", () => res(true));
      sock.once("error", () => res(false));
      setTimeout(() => res(false), 15000);
    });
    if (!ok) break;
    sock.write("GET /files/10Mb.dat HTTP/1.1\r\nHost: proof.ovh.net\r\nConnection: close\r\n\r\n");
    await new Promise((res) => {
      sock.on("data", (d) => {
        bytes += d.length;
        if (bytes - lastReport > 5 * 1048576) {
          lastReport = bytes;
          process.stdout.write(`  run ${run}: ${(bytes / 1048576).toFixed(0)} MiB, ~${u} units\n`);
        }
      });
      sock.on("close", res);
      sock.on("end", res);
      sock.on("error", res);
      s.wsClosed.then(res);
      const keepAlive = setInterval(() => {}, 1000); // never let Node exit mid-transfer
      s.wsClosed.then(() => clearInterval(keepAlive));
      sock.on("close", () => clearInterval(keepAlive));
    });
  }
  await Promise.race([s.wsClosed, sleep(3000)]);
  const c = s.closeInfo;
  s.end();
  return { run, units: u, mib: +(bytes / 1048576).toFixed(1), secs: +((Date.now() - t0) / 1000).toFixed(1), close: c ? `${c.code} ${c.reason}` : "open" };
}

const results = [];
for (let i = 1; i <= runs; i++) {
  const r = await once(i);
  console.log(r);
  results.push(r);
}
const killed = results.filter((r) => !/^(1000|1013)/.test(r.close) && r.close !== "open");
if (killed.length) {
  const min = Math.min(...killed.map((r) => r.units));
  console.log(`\nlowest unit count at an abnormal close: ${min} -> suggested CPU_UNITS_SOFT ~ ${Math.floor(min * 0.6)}`);
} else {
  console.log("\nno abnormal close observed: the platform did not stop these sessions for CPU");
}
