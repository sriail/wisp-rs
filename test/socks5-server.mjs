// Minimal SOCKS5 server for tests (RFC 1928 CONNECT, RFC 1929 username/password).
// Records every CONNECT so tests can check what the Worker sent through the proxy.
//   startSocks5({ port, username, password, deny }) -> { port, log, creds, close() }
//   creds.username / creds.password can be changed while running (null username = no auth).
//   deny(host, port) may return a SOCKS5 reply code (e.g. 0x04) to refuse a target.
import net from "node:net";

export function startSocks5({ host = "127.0.0.1", port = 0, username = null, password = null, deny = () => 0 } = {}) {
  const log = [];
  const creds = { username, password };
  const sockets = new Set();
  const server = net.createServer((client) => {
    sockets.add(client);
    client.on("close", () => sockets.delete(client));
    let buf = Buffer.alloc(0);
    let state = "greeting";
    const entry = { auth: null, atyp: null, host: null, port: null, rep: null };
    client.on("error", () => {});
    const take = (n) => {
      if (buf.length < n) return null;
      const out = buf.subarray(0, n);
      buf = buf.subarray(n);
      return out;
    };
    const reply = (rep) => client.write(Buffer.from([5, rep, 0, 1, 0, 0, 0, 0, 0, 0]));
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      for (;;) {
        if (state === "greeting") {
          if (buf.length < 2 || buf.length < 2 + buf[1]) return;
          const methods = [...take(2 + buf[1]).subarray(2)];
          const want = creds.username ? 2 : 0;
          if (!methods.includes(want)) {
            client.end(Buffer.from([5, 0xff]));
            return;
          }
          client.write(Buffer.from([5, want]));
          state = want === 2 ? "auth" : "request";
        } else if (state === "auth") {
          if (buf.length < 2 || buf.length < 3 + buf[1] || buf.length < 3 + buf[1] + buf[2 + buf[1]]) return;
          const ulen = buf[1];
          const plen = buf[2 + ulen];
          const raw = take(3 + ulen + plen);
          const u = raw.subarray(2, 2 + ulen).toString();
          const p = raw.subarray(3 + ulen).toString();
          entry.auth = u === creds.username && p === creds.password ? "ok" : "rejected";
          if (entry.auth !== "ok") {
            log.push({ ...entry });
            client.end(Buffer.from([1, 1]));
            return;
          }
          client.write(Buffer.from([1, 0]));
          state = "request";
        } else if (state === "request") {
          if (buf.length < 5) return;
          const atyp = buf[3];
          const need = atyp === 1 ? 10 : atyp === 4 ? 22 : atyp === 3 ? 7 + buf[4] : -1;
          if (need < 0) return reply(8), client.end();
          if (buf.length < need) return;
          const req = take(need);
          entry.atyp = atyp;
          entry.host =
            atyp === 1 ? [...req.subarray(4, 8)].join(".")
            : atyp === 3 ? req.subarray(5, 5 + req[4]).toString()
            : req.subarray(4, 20).toString("hex").replace(/(.{4})(?!$)/g, "$1:");
          entry.port = req.readUInt16BE(need - 2);
          const rep = deny(entry.host, entry.port) || 0;
          if (rep) {
            entry.rep = rep;
            log.push({ ...entry });
            reply(rep);
            client.end();
            return;
          }
          client.pause();
          client.off("data", onData);
          const up = net.connect(entry.port, entry.host, () => {
            entry.rep = 0;
            log.push({ ...entry });
            reply(0);
            if (buf.length) up.write(buf);
            client.pipe(up).pipe(client);
            client.resume();
          });
          up.on("error", () => {
            if (entry.rep === null) {
              entry.rep = 4;
              log.push({ ...entry });
              reply(4);
            }
            client.destroy();
          });
          client.on("close", () => up.destroy());
          return;
        }
      }
    };
    client.on("data", onData);
  });
  return new Promise((resolve) => {
    server.listen(port, host, () =>
      resolve({
        port: server.address().port,
        log,
        creds,
        close: () => {
          for (const s of sockets) s.destroy();
          return new Promise((r) => server.close(r));
        },
      }),
    );
  });
}
