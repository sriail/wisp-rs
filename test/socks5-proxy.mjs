// Minimal SOCKS5 server for tests (RFC 1928 CONNECT + RFC 1929 username/password), no dependencies.
// It logs every CONNECT, can be told to fail on purpose, and serves "echo hosts" itself instead of
// dialing out, so the fallback path can be tested without depending on a real rejected host.
import net from "node:net";

/** The proxy `run.mjs dev-socks5` points the Worker at (password exercises percent-decoding). */
export const PROXY = {
  host: "127.0.0.1",
  port: Number(process.env.SOCKS5_PROXY_PORT || 10800),
  user: "wisp",
  pass: "p@ss:w/rd",
};
export const PROXY_URL = `socks5h://${encodeURIComponent(PROXY.user)}:${encodeURIComponent(PROXY.pass)}@${PROXY.host}:${PROXY.port}`;

function reader(sock) {
  let buf = Buffer.alloc(0);
  let wake = null;
  let ended = false;
  const onData = (d) => { buf = Buffer.concat([buf, d]); wake?.(); };
  const onEnd = () => { ended = true; wake?.(); };
  sock.on("data", onData);
  sock.on("end", onEnd);
  sock.on("error", onEnd);
  return {
    async read(n) {
      while (buf.length < n) {
        if (ended) throw new Error("eof");
        await new Promise((r) => (wake = r));
        wake = null;
      }
      const out = buf.subarray(0, n);
      buf = buf.subarray(n);
      return out;
    },
    /** Stops buffering; returns bytes received past the handshake. */
    detach() {
      sock.off("data", onData);
      const rest = buf;
      buf = Buffer.alloc(0);
      return rest;
    },
  };
}

const OK_REPLY = Buffer.from([5, 0, 0, 1, 127, 0, 0, 1, 0, 0]);
const failReply = (rep) => Buffer.from([5, rep, 0, 1, 0, 0, 0, 0, 0, 0]);

/**
 * Starts the proxy. Returned `state`:
 *   log        [{ host, port, atyp, user }] for every CONNECT request that passed auth
 *   authFails  number of rejected logins
 *   rejectAuth when true, every login fails
 *   reply      non-zero → answer every CONNECT with this REP code
 *   echoHosts  Set of hostnames the proxy serves itself as a byte-exact echo
 */
export async function startProxy({ host = PROXY.host, port = PROXY.port, user = PROXY.user, pass = PROXY.pass } = {}) {
  const state = { log: [], authFails: 0, rejectAuth: false, reply: 0, echoHosts: new Set() };
  const conns = new Set();
  const server = net.createServer(async (c) => {
    conns.add(c);
    c.on("close", () => conns.delete(c));
    c.on("error", () => {});
    const r = reader(c);
    try {
      const [ver, n] = await r.read(2);
      const methods = await r.read(n);
      if (ver !== 5 || !methods.includes(2)) return void c.end(Buffer.from([5, 0xff]));
      c.write(Buffer.from([5, 2]));
      const [, ulen] = await r.read(2);
      const u = (await r.read(ulen)).toString();
      const [plen] = await r.read(1);
      const p = (await r.read(plen)).toString();
      if (state.rejectAuth || u !== user || p !== pass) {
        state.authFails++;
        return void c.end(Buffer.from([1, 1]));
      }
      c.write(Buffer.from([1, 0]));
      const [, cmd, , atyp] = await r.read(4);
      let dst;
      if (atyp === 1) dst = [...(await r.read(4))].join(".");
      else if (atyp === 3) dst = (await r.read((await r.read(1))[0])).toString();
      else if (atyp === 4) dst = (await r.read(16)).toString("hex").match(/.{4}/g).join(":");
      else return void c.end(failReply(8));
      const dport = (await r.read(2)).readUInt16BE(0);
      state.log.push({ host: dst, port: dport, atyp, user: u });
      if (cmd !== 1) return void c.end(failReply(7));
      if (state.reply) return void c.end(failReply(state.reply));
      if (state.echoHosts.has(dst)) {
        c.write(OK_REPLY);
        const rest = r.detach();
        if (rest.length) c.write(rest);
        c.on("data", (d) => c.write(d));
        c.on("end", () => c.end());
        return;
      }
      const up = net.connect(dport, dst, () => {
        c.write(OK_REPLY);
        const rest = r.detach();
        if (rest.length) up.write(rest);
        c.pipe(up).pipe(c);
      });
      up.on("error", () => c.end(failReply(5)));
    } catch {
      c.destroy();
    }
  });
  await new Promise((res, rej) => { server.once("error", rej); server.listen(port, host, res); });
  return {
    state,
    close: () => new Promise((res) => { for (const c of conns) c.destroy(); server.close(() => res()); }),
  };
}
