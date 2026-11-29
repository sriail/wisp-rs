// Minimal byte-level Wisp v1 client for tests (Node >= 22: global WebSocket).
import { Duplex } from "node:stream";

export const T = { CONNECT: 0x01, DATA: 0x02, CONTINUE: 0x03, CLOSE: 0x04 };
const enc = new TextEncoder();

export function packet(type, sid, payload = new Uint8Array(0)) {
  const b = new Uint8Array(5 + payload.length);
  b[0] = type;
  new DataView(b.buffer).setUint32(1, sid, true);
  b.set(payload, 5);
  return b;
}

export function connectPayload(host, port, streamType = 0x01) {
  const h = typeof host === "string" ? enc.encode(host) : host;
  const p = new Uint8Array(3 + h.length);
  p[0] = streamType;
  p[1] = port & 0xff;
  p[2] = port >> 8;
  p.set(h, 3);
  return p;
}

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

class StreamState {
  constructor(credit) {
    this.packets = []; // every packet for this sid, in order
    this.queue = []; // undelivered packets for next()
    this.waiters = [];
    this.credit = credit;
    this.creditWaiters = [];
    this.continues = [];
    this.closed = null; // close reason
    this.closeCount = 0;
    this.ondata = null;
    this.onclose = null;
    this.buf = Buffer.alloc(0); // HTTP reader leftover
  }
}

export class WispSession {
  /** Opens a session and waits for the mandatory first CONTINUE (stream 0). */
  static open(url, { timeout = 15000 } = {}) {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(url);
      ws.binaryType = "arraybuffer";
      const t = setTimeout(() => {
        try { ws.close(); } catch {}
        reject(new Error("timed out waiting for handshake"));
      }, timeout);
      const s = new WispSession(ws);
      s._onFirst = (first) => {
        clearTimeout(t);
        resolve(s);
      };
      ws.addEventListener("error", (e) => {
        clearTimeout(t);
        reject(new Error("websocket error: " + (e.message || e.type)));
      });
      ws.addEventListener("close", (e) => {
        clearTimeout(t);
        if (!s.first) reject(new Error(`closed before handshake (${e.code})`));
      });
    });
  }

  constructor(ws) {
    this.ws = ws;
    this.first = null; // raw bytes of the first message
    this.bufferSize = 0;
    this.streams = new Map();
    this.allPackets = [];
    this.wsClosed = new Promise((r) => ws.addEventListener("close", (e) => r({ code: e.code, reason: e.reason })));
    this.closeInfo = null;
    this.wsClosed.then((c) => {
      this.closeInfo = c;
      for (const st of this.streams.values()) {
        st.waiters.splice(0).forEach((w) => w(null));
        st.creditWaiters.splice(0).forEach((w) => w(false));
        st.ondata?.(null);
      }
    });
    ws.addEventListener("message", (ev) => this._onMessage(ev.data));
  }

  stream(sid) {
    let st = this.streams.get(sid);
    if (!st) {
      st = new StreamState(this.bufferSize);
      this.streams.set(sid, st);
    }
    return st;
  }

  _onMessage(data) {
    if (typeof data === "string") {
      this.textReceived = (this.textReceived || 0) + 1;
      return;
    }
    const b = new Uint8Array(data);
    if (!this.first) {
      this.first = b;
      if (b[0] === T.CONTINUE && b.length === 9) this.bufferSize = new DataView(b.buffer).getUint32(5, true);
      this._onFirst?.(b);
      return;
    }
    if (b.length < 5) return;
    const type = b[0];
    const sid = new DataView(b.buffer, b.byteOffset).getUint32(1, true);
    const payload = b.subarray(5);
    const p = { type, sid, payload, at: Date.now() };
    const st = this.stream(sid);
    if (type !== T.DATA) {
      this.allPackets.push(p);
      st.packets.push(p);
    } else {
      st.dataPackets = (st.dataPackets || 0) + 1;
      st.dataBytes = (st.dataBytes || 0) + payload.length;
    }
    if (type === T.CONTINUE) {
      const v = new DataView(payload.buffer, payload.byteOffset).getUint32(0, true);
      st.credit = v;
      st.continues.push(v);
      st.creditWaiters.splice(0).forEach((w) => w(true));
    } else if (type === T.CLOSE) {
      st.closed = payload[0];
      st.closeCount++;
      st.creditWaiters.splice(0).forEach((w) => w(false));
      st.onclose?.(payload[0]);
    } else if (type === T.DATA && st.ondata) {
      st.ondata(Buffer.from(payload));
      return; // consumed by the listener
    }
    if (st.waiters.length) st.waiters.shift()(p);
    else st.queue.push(p);
  }

  raw(bytes) {
    this.ws.send(bytes);
  }

  connect(sid, host, port, streamType = 0x01) {
    this.stream(sid).credit = this.bufferSize;
    this.raw(packet(T.CONNECT, sid, connectPayload(host, port, streamType)));
  }

  /** Sends DATA, honouring the CONTINUE window (splits into <= 16 KiB packets). */
  async send(sid, bytes) {
    const st = this.stream(sid);
    const u8 = typeof bytes === "string" ? enc.encode(bytes) : bytes;
    for (let off = 0; off < u8.length || (off === 0 && u8.length === 0); off += 16384) {
      while (st.credit <= 0) {
        if (st.closed !== null || this.closeInfo) return false;
        const ok = await new Promise((r) => st.creditWaiters.push(r));
        if (!ok) return false;
      }
      if (st.closed !== null || this.closeInfo) return false;
      st.credit--;
      this.raw(packet(T.DATA, sid, u8.subarray(off, off + 16384)));
      if (u8.length === 0) break;
    }
    return true;
  }

  close(sid, reason = 0x02) {
    this.raw(packet(T.CLOSE, sid, Uint8Array.of(reason)));
  }

  /** Next packet for sid, or null after `ms`. */
  next(sid, ms = 10000) {
    const st = this.stream(sid);
    if (st.queue.length) return Promise.resolve(st.queue.shift());
    if (this.closeInfo) return Promise.resolve(null);
    return new Promise((resolve) => {
      let done = false;
      const w = (p) => {
        if (!done) {
          done = true;
          clearTimeout(t);
          resolve(p);
        }
      };
      const t = setTimeout(() => {
        done = true;
        const i = st.waiters.indexOf(w);
        if (i >= 0) st.waiters.splice(i, 1);
        resolve(null);
      }, ms);
      st.waiters.push(w);
    });
  }

  /** Waits for the CLOSE of sid; returns its reason or null on timeout. */
  async waitClose(sid, ms = 10000) {
    const deadline = Date.now() + ms;
    const st = this.stream(sid);
    while (st.closed === null) {
      const left = deadline - Date.now();
      if (left <= 0) return null;
      const p = await this.next(sid, left);
      if (!p) return st.closed;
    }
    return st.closed;
  }

  /**
   * Reads one HTTP/1.x response from a stream (chunked / content-length / close-delimited).
   * Leftover bytes stay buffered for the next call (keep-alive).
   */
  async readHttp(sid, { ms = 20000, head = false } = {}) {
    const st = this.stream(sid);
    const deadline = Date.now() + ms;
    const pull = async () => {
      const left = deadline - Date.now();
      if (left <= 0) throw new Error("timeout reading HTTP response");
      const p = await this.next(sid, left);
      if (!p) throw new Error("timeout/ws closed reading HTTP response");
      if (p.type === T.CLOSE) return false;
      if (p.type === T.DATA) st.buf = Buffer.concat([st.buf, Buffer.from(p.payload)]);
      return true;
    };
    let idx;
    while ((idx = st.buf.indexOf("\r\n\r\n")) < 0) {
      if (!(await pull())) throw new Error(`stream closed (0x${st.closed?.toString(16)}) before response head`);
    }
    const headText = st.buf.subarray(0, idx).toString("latin1");
    st.buf = st.buf.subarray(idx + 4);
    const [statusLine, ...lines] = headText.split("\r\n");
    const status = Number(statusLine.split(" ")[1]);
    const headers = lines.map((l) => {
      const i = l.indexOf(":");
      return [l.slice(0, i).trim().toLowerCase(), l.slice(i + 1).trim()];
    });
    const get = (n) => headers.filter(([k]) => k === n).map(([, v]) => v);
    let body = Buffer.alloc(0);
    const noBody = head || status === 204 || status === 304 || (status >= 100 && status < 200);
    if (noBody) {
      // nothing
    } else if (get("transfer-encoding").some((v) => /chunked/i.test(v))) {
      const parts = [];
      for (;;) {
        let i;
        while ((i = st.buf.indexOf("\r\n")) < 0) if (!(await pull())) throw new Error("closed mid chunk-size");
        const size = parseInt(st.buf.subarray(0, i).toString(), 16);
        st.buf = st.buf.subarray(i + 2);
        if (size === 0) {
          while (st.buf.indexOf("\r\n") < 0) if (!(await pull())) throw new Error("closed in trailers");
          // no trailers expected: consume final CRLF
          st.buf = st.buf.subarray(st.buf.indexOf("\r\n") + 2);
          break;
        }
        while (st.buf.length < size + 2) if (!(await pull())) throw new Error("closed mid chunk");
        parts.push(st.buf.subarray(0, size));
        st.buf = st.buf.subarray(size + 2);
      }
      body = Buffer.concat(parts);
    } else if (get("content-length").length) {
      const n = Number(get("content-length")[0]);
      while (st.buf.length < n) if (!(await pull())) throw new Error("closed mid body");
      body = st.buf.subarray(0, n);
      st.buf = st.buf.subarray(n);
    } else {
      while (await pull()) {}
      body = st.buf;
      st.buf = Buffer.alloc(0);
    }
    return { status, statusLine, headers, get, body };
  }

  /** A Node Duplex over a Wisp stream (for tls.connect over raw passthrough). */
  duplex(sid) {
    const st = this.stream(sid);
    const self = this;
    const d = new Duplex({
      read() {},
      write(chunk, _enc, cb) {
        self.send(sid, new Uint8Array(chunk)).then(() => cb(), cb);
      },
      final(cb) {
        cb();
      },
    });
    for (const p of st.queue.splice(0)) if (p.type === T.DATA) d.push(Buffer.from(p.payload));
    st.ondata = (b) => (b === null ? d.push(null) : d.push(b));
    st.onclose = () => d.push(null);
    return d;
  }

  end() {
    try {
      this.ws.close(1000, "done");
    } catch {}
  }
}

/** Tiny test runner. */
export function runner(title) {
  const results = [];
  const only = process.argv.filter((a) => a.startsWith("--only=")).map((a) => a.slice(7));
  return {
    async test(name, fn, { skip = false } = {}) {
      if (skip || (only.length && !only.some((o) => name.includes(o)))) {
        results.push({ name, status: "skip" });
        console.log(`  - SKIP ${name}`);
        return;
      }
      const t0 = Date.now();
      try {
        const note = await fn();
        results.push({ name, status: "pass" });
        console.log(`  ✓ ${name} (${Date.now() - t0} ms)${note ? " — " + note : ""}`);
      } catch (e) {
        results.push({ name, status: "fail", error: e });
        console.log(`  ✗ ${name} (${Date.now() - t0} ms)\n      ${String(e?.stack || e).split("\n").slice(0, 4).join("\n      ")}`);
      }
    },
    done() {
      const f = results.filter((r) => r.status === "fail").length;
      const p = results.filter((r) => r.status === "pass").length;
      console.log(`\n${title}: ${p} passed, ${f} failed, ${results.length - p - f} skipped`);
      return f;
    },
  };
}

export function assert(cond, msg) {
  if (!cond) throw new Error("assertion failed: " + msg);
}
export function eq(a, b, msg) {
  if (a !== b) throw new Error(`${msg}: expected ${JSON.stringify(b)}, got ${JSON.stringify(a)}`);
}
