//! Wisp v1.2 (TCP-only) server engine for Cloudflare Workers — PORTING.md §6.
//!
//! Everything lives in this file as inline modules:
//! `consts` · `util` · `codec` · `errors` · `limits` · `pool` · `sniff` · `session` ·
//! `fetch_head` (`http_in`, `http_out`) · `connect_head`.
//!
//! Design summary:
//! * One `Session` per WebSocket, owned through `Rc` — no global or static mutable state.
//! * Streams on ports 80/443 are *sniffed*: plaintext HTTP goes to the fetch queue (served with
//!   `fetch()`), anything else (TLS from epoxy-tls / libcurl.js, Upgrade, CONNECT, unknown) goes to
//!   the connect queue and is passed through raw over `connect()`. Other ports go straight to the
//!   connect queue.
//! * A fixed set of head tasks (spawned once per session) pull jobs from two bounded queues and
//!   share a pool of 6 connection tokens (the Workers per-invocation connection ceiling).
//!   Raw-TCP concurrency per session therefore equals `CONNECT_HEADS`; further raw streams wait in
//!   the queue (and time out with 0x43 after `QUEUE_WAIT_MS`). This is inherent to the design.
//! * Every stream has its own FIFO with CONTINUE-based flow control. A stream is "closed" exactly
//!   when its entry is removed from the stream table; removal happens once, so at most one CLOSE
//!   is ever sent per stream.

pub use consts::Config;
pub use session::run_session;

// ---------------------------------------------------------------------------------------------
pub mod consts {
    /// Per-stream buffer advertised in CONTINUE (packets).
    pub const STREAM_BUFFER_PACKETS: u32 = 128;
    /// Hard cap on bytes queued per stream (isolate memory is 128 MB).
    pub const MAX_STREAM_QUEUED_BYTES: usize = 4 * 1024 * 1024;
    /// Max bytes per server→client DATA payload.
    pub const MAX_DATA_PAYLOAD: usize = 16 * 1024;
    /// Hard ceiling of simultaneous outbound connections. Not configurable above 6.
    pub const CONNECTION_TOKENS: usize = 6;
    pub const FETCH_HEADS: u32 = 4;
    /// ≤ 3 so at least 3 tokens always remain usable by fetch heads.
    pub const CONNECT_HEADS: u32 = 2;
    pub const FETCH_QUEUE_DEPTH: usize = 64;
    pub const CONNECT_QUEUE_DEPTH: usize = 32;
    pub const QUEUE_WAIT_MS: u64 = 15_000;
    pub const CONNECT_TIMEOUT_MS: u64 = 10_000;
    pub const STREAM_IDLE_MS: u64 = 60_000;
    pub const MAX_HEADER_BYTES: usize = 32 * 1024;
    pub const MAX_REQUEST_BODY_BYTES: usize = 1024 * 1024;
    pub const SUBREQUEST_HARD: u32 = 50;
    pub const SUBREQUEST_SOFT: u32 = 47;
    pub const DRAIN_GRACE_MS: u64 = 3_000;
    /// "Try again later" — allowed by Workers' close-code rules.
    pub const WS_DRAIN_CLOSE_CODE: u16 = 1013;
    /// Heuristic CPU-unit ceiling; calibrated against Error 1102 (see README). Tunable via env.
    pub const CPU_UNITS_SOFT: u64 = 16_000;
    /// How long a port-80/443 stream may wait for its first bytes before it is treated as raw.
    pub const SNIFF_WAIT_MS: u64 = 2_000;
    /// While raw-TCP jobs are waiting for a connect head, an active raw stream that has been
    /// silent this long is closed with 0x47 (idle) to free its head. Clients' connection pools
    /// (hyper in epoxy-tls) keep idle TLS connections open, which would otherwise block every
    /// other HTTPS host behind CONNECT_HEADS for up to STREAM_IDLE_MS.
    pub const PRESSURE_IDLE_MS: u64 = 5_000;
    /// Bytes examined by the sniffer (enough for "OPTIONS ").
    pub const SNIFF_BYTES: usize = 8;

    // Packet types.
    pub const PKT_CONNECT: u8 = 0x01;
    pub const PKT_DATA: u8 = 0x02;
    pub const PKT_CONTINUE: u8 = 0x03;
    pub const PKT_CLOSE: u8 = 0x04;
    // Stream types.
    pub const STREAM_TCP: u8 = 0x01;
    pub const STREAM_UDP: u8 = 0x02;

    // Close reasons (server → client).
    #[allow(dead_code)] // "anything else": avoided in favour of specific codes
    pub const REASON_UNSPECIFIED: u8 = 0x01;
    pub const REASON_VOLUNTARY: u8 = 0x02;
    pub const REASON_NETWORK_ERROR: u8 = 0x03;
    pub const REASON_INVALID: u8 = 0x41;
    pub const REASON_UNREACHABLE: u8 = 0x42;
    pub const REASON_TIMEOUT: u8 = 0x43;
    pub const REASON_REFUSED: u8 = 0x44;
    pub const REASON_DATA_TIMEOUT: u8 = 0x47;
    pub const REASON_BLOCKED: u8 = 0x48;
    pub const REASON_THROTTLED: u8 = 0x49;
    /// Answer to UDP CONNECTs. The brief's "0x04 Not Allowed" is the CLOSE *packet type*; the
    /// closest *reason* in the spec is 0x48 (blocked by the proxy). Change it here only.
    pub const CLOSE_NOT_ALLOWED: u8 = REASON_BLOCKED;

    /// Runtime configuration from `[vars]` (all optional, parsed, clamped, defaulted).
    #[derive(Clone, Debug)]
    pub struct Config {
        pub fetch_heads: u32,
        pub connect_heads: u32,
        pub buffer_packets: u32,
        pub subrequest_soft: u32,
        pub cpu_units_soft: u64,
        /// Always starts and ends with "/".
        pub path_prefix: String,
        /// `DEBUG_STATS=1`: log one stats line per session (subrequests, CPU units, token
        /// high-water mark). Off by default to keep logging minimal.
        pub debug_stats: bool,
        /// Optional upstream SOCKS5 proxy for raw TCP (see `socks5`). `None` = not configured.
        pub socks5: Option<Socks5>,
        /// `SOCKS5_MODE=always` sends every raw-TCP stream through the proxy; the default
        /// (`fallback`) uses it only when `connect()` refuses the target (Cloudflare IPs).
        pub socks5_always: bool,
    }

    /// Upstream SOCKS5 proxy. Built from `SOCKS5_URL` (`host`, `host:port` or
    /// `socks5h://user:pass@host:port`), with `SOCKS5_PORT`, `SOCKS5_USERNAME` and
    /// `SOCKS5_PASSWORD` overriding the URL's parts. The target hostname is always sent to the
    /// proxy unresolved (socks5h semantics), so `socks5://` and `socks5h://` behave the same.
    #[derive(Clone, PartialEq, Eq)]
    pub struct Socks5 {
        pub host: String,
        pub port: u16,
        pub username: Option<String>,
        pub password: Option<String>,
    }

    impl std::fmt::Debug for Socks5 {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Socks5")
                .field("host", &self.host)
                .field("port", &self.port)
                .field("username", &self.username)
                .field("password", &self.password.as_ref().map(|_| "<redacted>"))
                .finish()
        }
    }

    pub const SOCKS5_DEFAULT_PORT: u16 = 1080;

    fn percent_decode(s: &str) -> String {
        let b = s.as_bytes();
        let mut out = Vec::with_capacity(b.len());
        let mut i = 0;
        let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
        while i < b.len() {
            if b[i] == b'%' && i + 2 < b.len() {
                if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                    out.push(h << 4 | l);
                    i += 3;
                    continue;
                }
            }
            out.push(b[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    impl Socks5 {
        /// `None` when `SOCKS5_URL` is unset or unusable (an unusable value disables the proxy
        /// rather than failing every request).
        pub fn from_vars(get: &dyn Fn(&str) -> Option<String>) -> Option<Socks5> {
            // Accept `SOCKS5-URL` style names too (Cloudflare allows dashes in variable names).
            let var = |name: &str| {
                get(name)
                    .or_else(|| get(&name.replace('_', "-")))
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty())
            };
            let raw = var("SOCKS5_URL")?;
            let lower = raw.to_ascii_lowercase();
            let rest = if let Some(i) = lower.find("://") {
                if !matches!(&lower[..i], "socks5" | "socks5h") {
                    return None;
                }
                &raw[i + 3..]
            } else {
                raw.as_str()
            };
            let rest = rest.split(['/', '?', '#']).next().unwrap_or("");
            let (userinfo, hostport) = match rest.rfind('@') {
                Some(i) => (Some(&rest[..i]), &rest[i + 1..]),
                None => (None, rest),
            };
            let (mut host, mut port) = if let Some(after) = hostport.strip_prefix('[') {
                let end = after.find(']')?;
                let tail = &after[end + 1..];
                (after[..end].to_string(), tail.strip_prefix(':').map(str::to_string))
            } else {
                match hostport.rsplit_once(':') {
                    Some((h, p)) => (h.to_string(), Some(p.to_string())),
                    None => (hostport.to_string(), None),
                }
            };
            if let Some(p) = var("SOCKS5_PORT") {
                port = Some(p);
            }
            let port = match port {
                Some(p) => p.trim().parse::<u16>().ok().filter(|p| *p != 0)?,
                None => SOCKS5_DEFAULT_PORT,
            };
            host = host.trim().to_string();
            if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return None;
            }
            let (mut username, mut password) = match userinfo {
                Some(u) => match u.split_once(':') {
                    Some((a, b)) => (Some(percent_decode(a)), Some(percent_decode(b))),
                    None => (Some(percent_decode(u)), None),
                },
                None => (None, None),
            };
            if let Some(u) = var("SOCKS5_USERNAME") {
                username = Some(u);
            }
            if let Some(p) = get("SOCKS5_PASSWORD").or_else(|| get("SOCKS5-PASSWORD")) {
                if !p.is_empty() {
                    password = Some(p);
                }
            }
            let username = username.filter(|u| !u.is_empty());
            Some(Socks5 { host, port, username, password })
        }
    }

    impl Default for Config {
        fn default() -> Self {
            Config::from_vars(|_| None)
        }
    }

    impl Config {
        pub fn from_vars(get: impl Fn(&str) -> Option<String>) -> Config {
            fn num<T: std::str::FromStr>(v: Option<String>) -> Option<T> {
                v?.trim().parse().ok()
            }
            let mut prefix = get("PATH_PREFIX")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "/".to_string());
            if !prefix.starts_with('/') {
                prefix.insert(0, '/');
            }
            if !prefix.ends_with('/') {
                prefix.push('/');
            }
            Config {
                fetch_heads: num(get("FETCH_HEADS")).unwrap_or(FETCH_HEADS).clamp(1, 4),
                connect_heads: num(get("CONNECT_HEADS")).unwrap_or(CONNECT_HEADS).clamp(1, 3),
                buffer_packets: num(get("STREAM_BUFFER_PACKETS"))
                    .unwrap_or(STREAM_BUFFER_PACKETS)
                    .clamp(2, 1024),
                subrequest_soft: num(get("SUBREQUEST_SOFT_LIMIT"))
                    .unwrap_or(SUBREQUEST_SOFT)
                    .clamp(1, SUBREQUEST_HARD - 1),
                cpu_units_soft: num(get("CPU_UNITS_SOFT")).unwrap_or(CPU_UNITS_SOFT).max(100),
                path_prefix: prefix,
                debug_stats: get("DEBUG_STATS")
                    .map(|v| matches!(v.trim(), "1" | "true" | "yes"))
                    .unwrap_or(false),
                socks5: Socks5::from_vars(&get),
                socks5_always: get("SOCKS5_MODE")
                    .or_else(|| get("SOCKS5-MODE"))
                    .map(|v| v.trim().eq_ignore_ascii_case("always"))
                    .unwrap_or(false),
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
/// Small single-threaded async helpers (wasm32 on Workers has no threads).
pub mod util {
    use futures_util::future::{select, Either};
    use std::cell::RefCell;
    use std::future::Future;
    use std::pin::{pin, Pin};
    use std::rc::Rc;
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;

    pub fn now_ms() -> u64 {
        ::worker::Date::now().as_millis()
    }

    pub async fn sleep_ms(ms: u64) {
        ::worker::Delay::from(Duration::from_millis(ms.min(i32::MAX as u64))).await
    }

    /// Cooperative yield: a zero-length timer lets the event loop deliver other events.
    pub async fn yield_now() {
        ::worker::Delay::from(Duration::from_millis(0)).await
    }

    /// Polls both futures; returns whichever finishes first (the other is dropped).
    pub async fn race<A: Future, B: Future>(a: A, b: B) -> Either<A::Output, B::Output> {
        let a = pin!(a);
        let b = pin!(b);
        match select(a, b).await {
            Either::Left((x, _)) => Either::Left(x),
            Either::Right((y, _)) => Either::Right(y),
        }
    }

    #[derive(Default)]
    struct NotifyInner {
        notified: bool,
        waker: Option<Waker>,
    }

    /// Single-waiter wake-up flag. A notification sent while nobody waits is remembered.
    #[derive(Clone, Default)]
    pub struct Notify(Rc<RefCell<NotifyInner>>);

    impl Notify {
        pub fn notify(&self) {
            let waker = {
                let mut i = self.0.borrow_mut();
                i.notified = true;
                i.waker.take()
            };
            if let Some(w) = waker {
                w.wake();
            }
        }
        pub fn notified(&self) -> Notified {
            Notified(self.clone())
        }
    }

    pub struct Notified(Notify);

    impl Future for Notified {
        type Output = ();
        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            let mut i = (self.0).0.borrow_mut();
            if i.notified {
                i.notified = false;
                Poll::Ready(())
            } else {
                i.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
/// Packet encode/decode. Every packet is one binary WebSocket message:
/// `type: u8 | stream_id: u32 LE | payload`. All multi-byte fields are little-endian.
pub mod codec {
    use super::consts::*;

    pub const HEADER_LEN: usize = 5;

    pub struct Frame<'a> {
        pub kind: u8,
        pub sid: u32,
        pub payload: &'a [u8],
    }

    /// `None` for messages shorter than 5 bytes (which are ignored).
    pub fn decode(m: &[u8]) -> Option<Frame<'_>> {
        if m.len() < HEADER_LEN {
            return None;
        }
        Some(Frame {
            kind: m[0],
            sid: u32::from_le_bytes([m[1], m[2], m[3], m[4]]),
            payload: &m[HEADER_LEN..],
        })
    }

    pub fn write_header(buf: &mut [u8], kind: u8, sid: u32) {
        buf[0] = kind;
        buf[1..5].copy_from_slice(&sid.to_le_bytes());
    }

    fn packet(kind: u8, sid: u32, payload_len: usize) -> Vec<u8> {
        let mut v = Vec::with_capacity(HEADER_LEN + payload_len);
        v.push(kind);
        v.extend_from_slice(&sid.to_le_bytes());
        v
    }

    pub fn continue_packet(sid: u32, buffer_remaining: u32) -> Vec<u8> {
        let mut v = packet(PKT_CONTINUE, sid, 4);
        v.extend_from_slice(&buffer_remaining.to_le_bytes());
        v
    }

    pub fn close_packet(sid: u32, reason: u8) -> Vec<u8> {
        let mut v = packet(PKT_CLOSE, sid, 1);
        v.push(reason);
        v
    }

    pub fn data_packet(sid: u32, payload: &[u8]) -> Vec<u8> {
        let mut v = packet(PKT_DATA, sid, payload.len());
        v.extend_from_slice(payload);
        v
    }

    /// One HTTP/1.1 chunk (`<hex>\r\n<bytes>\r\n`) wrapped in a single DATA packet.
    pub fn chunk_packet(sid: u32, piece: &[u8]) -> Vec<u8> {
        let size = format!("{:x}\r\n", piece.len());
        let mut v = packet(PKT_DATA, sid, size.len() + piece.len() + 2);
        v.extend_from_slice(size.as_bytes());
        v.extend_from_slice(piece);
        v.extend_from_slice(b"\r\n");
        v
    }

    pub struct Connect<'a> {
        pub stream_type: u8,
        pub port: u16,
        pub host: &'a [u8],
    }

    /// CONNECT payload: `stream_type: u8 | port: u16 LE | hostname (rest, no terminator)`.
    pub fn decode_connect(p: &[u8]) -> Option<Connect<'_>> {
        if p.len() < 1 + 2 + 1 {
            return None;
        }
        Some(Connect {
            stream_type: p[0],
            port: u16::from_le_bytes([p[1], p[2]]),
            host: &p[3..],
        })
    }
}

// ---------------------------------------------------------------------------------------------
/// `connect()` / `fetch()` errors arrive as strings; map them to close reasons (PORTING §7).
pub mod errors {
    use super::consts::*;

    pub fn is_subrequest_limit(msg: &str) -> bool {
        let s = msg.to_ascii_lowercase();
        s.contains("too many subrequests") || (s.contains("subrequest") && s.contains("limit"))
    }

    pub fn map(msg: &str) -> u8 {
        let s = msg.to_ascii_lowercase();
        if is_subrequest_limit(&s) {
            REASON_THROTTLED
        } else if s.contains("refused") {
            REASON_REFUSED
        } else if s.contains("timed out") || s.contains("timeout") {
            REASON_TIMEOUT
        } else if s.contains("resolve")
            || s.contains("dns")
            || s.contains("not found")
            || s.contains("no route")
            || s.contains("unreachable")
        {
            REASON_UNREACHABLE
        } else if s.contains("not allowed")
            || s.contains("cloudflare")
            || s.contains("loop")
            || s.contains("prohibited")
            || s.contains("proxy request failed")
            || s.contains("cannot connect to the specified address")
        {
            REASON_BLOCKED
        } else {
            REASON_NETWORK_ERROR
        }
    }

    /// `connect()` refusals that an upstream SOCKS5 proxy can route around: Cloudflare refuses
    /// its own address space with this text. DNS failures produce the same text, so they also
    /// take the proxy path (the proxy then answers "host unreachable", mapped to 0x42).
    pub fn is_cloudflare_refusal(msg: &str) -> bool {
        let s = msg.to_ascii_lowercase();
        s.contains("proxy request failed") || s.contains("cannot connect to the specified address")
    }
}

// ---------------------------------------------------------------------------------------------
/// SOCKS5 client handshake (RFC 1928, username/password auth from RFC 1929) for the optional
/// upstream proxy that the connect head uses when `connect()` refuses a target.
pub mod socks5 {
    use super::consts::*;
    use super::session::policy;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

    /// Method selection: always offer "no auth"; add username/password when configured.
    pub fn greeting(auth: bool) -> Vec<u8> {
        if auth {
            vec![5, 2, 0x00, 0x02]
        } else {
            vec![5, 1, 0x00]
        }
    }

    pub fn auth_request(user: &str, pass: &str) -> Option<Vec<u8>> {
        if user.is_empty() || user.len() > 255 || pass.len() > 255 {
            return None;
        }
        let mut v = vec![1, user.len() as u8];
        v.extend_from_slice(user.as_bytes());
        v.push(pass.len() as u8);
        v.extend_from_slice(pass.as_bytes());
        Some(v)
    }

    /// CONNECT request. Hostnames go to the proxy unresolved (ATYP 3, i.e. socks5h); IP
    /// literals use ATYP 1 / 4.
    pub fn connect_request(host: &str, port: u16) -> Option<Vec<u8>> {
        let mut v = vec![5, 1, 0];
        if let Some(a) = policy::parse_ipv4(host) {
            v.push(1);
            v.extend_from_slice(&a);
        } else if host.contains(':') {
            v.push(4);
            for g in policy::parse_ipv6(host)? {
                v.extend_from_slice(&g.to_be_bytes());
            }
        } else {
            if host.is_empty() || host.len() > 255 {
                return None;
            }
            v.push(3);
            v.push(host.len() as u8);
            v.extend_from_slice(host.as_bytes());
        }
        v.extend_from_slice(&port.to_be_bytes());
        Some(v)
    }

    /// Wisp close reason for a non-zero SOCKS5 reply code.
    pub fn reply_reason(rep: u8) -> u8 {
        match rep {
            0x02 => REASON_BLOCKED,             // not allowed by ruleset
            0x03 | 0x04 => REASON_UNREACHABLE,  // network / host unreachable
            0x05 => REASON_REFUSED,             // connection refused
            0x06 => REASON_TIMEOUT,             // TTL expired
            0x08 => REASON_INVALID,             // address type not supported
            _ => REASON_NETWORK_ERROR,          // general failure, command not supported, ...
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    pub enum Error {
        /// The proxy refused the target; carries the Wisp close reason.
        Target(u8),
        /// The proxy itself failed (I/O, protocol, auth). Logged; the stream gets 0x03.
        Proxy(&'static str),
    }

    impl Error {
        pub fn reason(&self) -> u8 {
            match self {
                Error::Target(r) => *r,
                Error::Proxy(_) => REASON_NETWORK_ERROR,
            }
        }
    }

    fn io(_: std::io::Error) -> Error {
        Error::Proxy("connection to the proxy failed during the handshake")
    }

    /// Runs the handshake on an already-open connection to the proxy. On success the stream is
    /// a raw tunnel to `host:port`.
    pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
        s: &mut S,
        proxy: &Socks5,
        host: &str,
        port: u16,
    ) -> Result<(), Error> {
        let request = connect_request(host, port).ok_or(Error::Target(REASON_INVALID))?;
        let creds = proxy
            .username
            .as_deref()
            .map(|u| (u, proxy.password.as_deref().unwrap_or("")));

        s.write_all(&greeting(creds.is_some())).await.map_err(io)?;
        let mut two = [0u8; 2];
        s.read_exact(&mut two).await.map_err(io)?;
        if two[0] != 5 {
            return Err(Error::Proxy("not a SOCKS5 proxy"));
        }
        match (two[1], creds) {
            (0x00, _) => {}
            (0x02, Some((user, pass))) => {
                let auth = auth_request(user, pass)
                    .ok_or(Error::Proxy("SOCKS5 username/password must be 1-255 bytes"))?;
                s.write_all(&auth).await.map_err(io)?;
                s.read_exact(&mut two).await.map_err(io)?;
                if two[1] != 0 {
                    return Err(Error::Proxy("proxy rejected the SOCKS5 username/password"));
                }
            }
            (0x02, None) => return Err(Error::Proxy("proxy requires SOCKS5_USERNAME/SOCKS5_PASSWORD")),
            _ => return Err(Error::Proxy("proxy accepted none of the offered auth methods")),
        }

        s.write_all(&request).await.map_err(io)?;
        let mut head = [0u8; 4];
        s.read_exact(&mut head).await.map_err(io)?;
        if head[0] != 5 {
            return Err(Error::Proxy("malformed SOCKS5 reply"));
        }
        if head[1] != 0 {
            return Err(Error::Target(reply_reason(head[1])));
        }
        // Skip BND.ADDR + BND.PORT.
        let rest = match head[3] {
            1 => 4 + 2,
            4 => 16 + 2,
            3 => {
                let mut len = [0u8; 1];
                s.read_exact(&mut len).await.map_err(io)?;
                len[0] as usize + 2
            }
            _ => return Err(Error::Proxy("malformed SOCKS5 reply")),
        };
        let mut skip = [0u8; 257];
        s.read_exact(&mut skip[..rest]).await.map_err(io)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
/// Subrequest and CPU accounting plus drain state (PORTING §6.11).
pub mod limits {
    use super::util::Notify;
    use std::cell::Cell;

    /// CPU-unit weights (heuristic; the CPU clock is unreadable on Workers).
    pub const UNITS_HTTP_HEAD: u64 = 10;
    pub const UNITS_DISPATCH: u64 = 5;

    /// 1 per packet, +1 per 4 KiB moved.
    pub fn packet_units(len: usize) -> u64 {
        1 + (len / 4096) as u64
    }

    pub struct Limits {
        used: Cell<u32>,
        soft: u32,
        cpu: Cell<u64>,
        cpu_soft: u64,
        draining: Cell<bool>,
        reason: Cell<&'static str>,
        pub drain_wake: Notify,
    }

    impl Limits {
        pub fn new(subrequest_soft: u32, cpu_soft: u64) -> Limits {
            Limits {
                used: Cell::new(0),
                soft: subrequest_soft,
                cpu: Cell::new(0),
                cpu_soft,
                draining: Cell::new(false),
                reason: Cell::new(""),
                drain_wake: Notify::default(),
            }
        }
        pub fn draining(&self) -> bool {
            self.draining.get()
        }
        pub fn reason(&self) -> &'static str {
            self.reason.get()
        }
        pub fn used(&self) -> u32 {
            self.used.get()
        }
        pub fn cpu(&self) -> u64 {
            self.cpu.get()
        }
        /// Would a new subrequest be allowed right now?
        pub fn can_reserve(&self) -> bool {
            !self.draining.get() && self.used.get() < self.soft
        }
        /// Charge one subrequest (every `fetch()` and every `connect()`). Once the soft limit is
        /// reached the session drains and later calls never reach the runtime.
        pub fn reserve(&self) -> bool {
            if !self.can_reserve() {
                return false;
            }
            self.used.set(self.used.get() + 1);
            if self.used.get() >= self.soft {
                self.start_drain("subrequest budget exhausted");
            }
            true
        }
        pub fn charge(&self, units: u64) {
            self.cpu.set(self.cpu.get() + units);
            if self.cpu.get() >= self.cpu_soft {
                self.start_drain("cpu budget exhausted");
            }
        }
        pub fn start_drain(&self, why: &'static str) {
            if !self.draining.get() {
                self.draining.set(true);
                self.reason.set(why);
                self.drain_wake.notify();
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
/// Bounded MPMC job queues, the 6-token connection pool, and queued jobs (PORTING §6.8).
pub mod pool {
    use super::consts::*;
    use super::util::Notify;
    use async_channel::{bounded, Receiver, Sender};
    use std::cell::Cell;
    use std::rc::Rc;

    /// A queued unit of work for one stream.
    pub struct Job {
        pub sid: u32,
        pub host: Rc<str>,
        pub port: u16,
        /// Bytes already consumed from the stream that must be written upstream first.
        pub replay: Vec<u8>,
        pub queued_at: u64,
        /// Set when the stream is closed (either side). Shared with the stream table entry.
        pub cancel: Rc<Cell<bool>>,
        /// Woken on new DATA and on cancel. Exactly one task waits on it at a time.
        pub wake: Notify,
        /// A parked keep-alive HTTP stream resumed by new data (already answered once, so it
        /// can no longer be demoted to raw passthrough).
        pub resumed: bool,
    }

    pub struct Pool {
        pub fetch_tx: Sender<Job>,
        pub fetch_rx: Receiver<Job>,
        pub connect_tx: Sender<Job>,
        pub connect_rx: Receiver<Job>,
        tok_tx: Sender<()>,
        tok_rx: Receiver<()>,
        in_use: Rc<Cell<usize>>,
        high_water: Rc<Cell<usize>>,
    }

    impl Pool {
        pub fn new() -> Pool {
            let (fetch_tx, fetch_rx) = bounded(FETCH_QUEUE_DEPTH);
            let (connect_tx, connect_rx) = bounded(CONNECT_QUEUE_DEPTH);
            let (tok_tx, tok_rx) = bounded(CONNECTION_TOKENS);
            for _ in 0..CONNECTION_TOKENS {
                let _ = tok_tx.try_send(());
            }
            Pool {
                fetch_tx,
                fetch_rx,
                connect_tx,
                connect_rx,
                tok_tx,
                tok_rx,
                in_use: Rc::new(Cell::new(0)),
                high_water: Rc::new(Cell::new(0)),
            }
        }

        /// Waits for one of the 6 connection tokens. `None` once the session is torn down.
        pub async fn acquire(&self) -> Option<Token> {
            self.tok_rx.recv().await.ok()?;
            let n = self.in_use.get() + 1;
            self.in_use.set(n);
            if n > self.high_water.get() {
                self.high_water.set(n);
            }
            debug_assert!(n <= CONNECTION_TOKENS, "connection token pool overrun");
            Some(Token {
                tx: self.tok_tx.clone(),
                in_use: self.in_use.clone(),
            })
        }

        pub fn high_water(&self) -> usize {
            self.high_water.get()
        }

        /// Closing the channels makes every head's `recv()` fail, so heads exit.
        pub fn close(&self) {
            self.fetch_tx.close();
            self.connect_tx.close();
            self.tok_tx.close();
        }
    }

    /// RAII connection token: returned to the pool on drop, on every exit path.
    pub struct Token {
        tx: Sender<()>,
        in_use: Rc<Cell<usize>>,
    }

    impl Drop for Token {
        fn drop(&mut self) {
            self.in_use.set(self.in_use.get().saturating_sub(1));
            let _ = self.tx.try_send(());
        }
    }
}

// ---------------------------------------------------------------------------------------------
/// First-bytes classification for port 80/443 streams (PORTING §0.1, §6.5).
pub mod sniff {
    pub const METHODS: [&[u8]; 7] = [
        b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ",
    ];

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Verdict {
        /// Plaintext HTTP request → fetch queue.
        Http,
        /// TLS, CONNECT, or unrecognised → connect queue (raw passthrough).
        Raw,
        /// Could still become a method token; wait for more bytes.
        NeedMore,
    }

    pub fn classify(b: &[u8]) -> Verdict {
        if b.is_empty() {
            return Verdict::NeedMore;
        }
        if b[0] == 0x16 {
            return Verdict::Raw; // TLS handshake record (`16 03 ..`) — never HTTP
        }
        if METHODS.iter().any(|m| b.starts_with(m)) {
            return Verdict::Http;
        }
        if b.starts_with(b"CONNECT ") {
            return Verdict::Raw;
        }
        let could_be = METHODS
            .iter()
            .chain(std::iter::once(&&b"CONNECT "[..]))
            .any(|m| b.len() < m.len() && m.starts_with(b));
        if could_be {
            Verdict::NeedMore
        } else {
            Verdict::Raw
        }
    }
}

// ---------------------------------------------------------------------------------------------
/// Stream table, WebSocket send/recv loop, CONNECT validation, flow control, drain, teardown.
pub mod session {
    use super::codec;
    use super::consts::*;
    use super::limits::{self, Limits};
    use super::pool::{Job, Pool};
    use super::sniff::{self, Verdict};
    use super::util::{now_ms, race, sleep_ms, Notify};
    use super::{connect_head, fetch_head};
    use ::worker::{AbortController, WebSocket, WebsocketEvent};
    use futures_util::future::Either;
    use futures_util::StreamExt;
    use std::cell::{Cell, RefCell};
    use std::collections::{HashMap, HashSet, VecDeque};
    use std::rc::Rc;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum State {
        /// Port 80/443: holding until the first bytes reveal the protocol.
        Sniffing,
        /// Waiting in a queue for a head (and a token).
        Queued,
        /// A head owns it.
        Active,
        /// Keep-alive HTTP stream between requests: holds no head; new DATA re-queues it.
        Parked,
    }
    // `New` is transient inside `on_connect`; `Closing`/`Closed` == removed from the table.

    pub struct Stream {
        pub state: State,
        pub host: Rc<str>,
        pub port: u16,
        fifo: VecDeque<Vec<u8>>,
        /// Packets received and not yet handed upstream (in the FIFO or in flight to upstream).
        queued_packets: u32,
        queued_bytes: usize,
        /// Upper bound on packets the client may still send under windows we have advertised
        /// (including packets already in flight). Invariant: `queued_packets + credit <= buf`,
        /// so a compliant client can never overrun the buffer and CONTINUE never overstates.
        credit: u32,
        pub cancel: Rc<Cell<bool>>,
        pub wake: Notify,
        pub abort: Option<AbortController>,
        park_gen: u32,
    }

    pub enum Pop {
        Packet(Vec<u8>),
        Empty,
        Gone,
    }

    pub enum Recv {
        Packet(Vec<u8>),
        Gone,
        Idle,
    }

    #[derive(Clone, Copy)]
    pub enum Queue {
        Fetch,
        Connect,
    }

    pub struct Session {
        pub ws: WebSocket,
        pub cfg: super::Config,
        pub dead: Cell<bool>,
        pub streams: RefCell<HashMap<u32, Stream>>,
        pub limits: Limits,
        pub pool: Pool,
        /// Wakes the main loop to end the session (drain finished or socket failed).
        pub end: Notify,
        /// Hosts whose direct `connect()` was refused this session; later streams to them go
        /// straight to the SOCKS5 proxy instead of spending a subrequest on a known refusal.
        pub proxied_hosts: RefCell<HashSet<Rc<str>>>,
    }

    pub async fn run_session(ws: WebSocket, cfg: super::Config) {
        // Recent compatibility dates give WebSockets the standard `binaryType = "blob"`, and
        // `MessageEvent::bytes()` reads a Blob as zero bytes, so every packet would be dropped.
        // Ask for ArrayBuffers explicitly so this works for any compatibility date.
        ws.as_ref().set_binary_type(::worker::web_sys::BinaryType::Arraybuffer);
        let sess = Rc::new(Session {
            ws: ws.clone(),
            limits: Limits::new(cfg.subrequest_soft, cfg.cpu_units_soft),
            cfg,
            dead: Cell::new(false),
            streams: RefCell::new(HashMap::new()),
            pool: Pool::new(),
            end: Notify::default(),
            proxied_hosts: RefCell::new(HashSet::new()),
        });

        // 1. The only unsolicited CONTINUE: stream 0 announces Wisp v1 and the per-stream buffer.
        sess.send(&codec::continue_packet(0, sess.cfg.buffer_packets));

        // 2. Heads are spawned once per session; the pool size is the concurrency limit.
        for _ in 0..sess.cfg.fetch_heads {
            wasm_bindgen_futures::spawn_local(fetch_head::run(sess.clone()));
        }
        for _ in 0..sess.cfg.connect_heads {
            wasm_bindgen_futures::spawn_local(connect_head::run(sess.clone()));
        }
        wasm_bindgen_futures::spawn_local(drain_task(sess.clone()));

        // 3. Event loop.
        let mut client_closed = false;
        let mut exit = "events-unavailable";
        match ws.events() {
            Ok(mut events) => loop {
                let ev = race(events.next(), sess.end.notified()).await;
                match ev {
                    Either::Left(Some(Ok(WebsocketEvent::Message(msg)))) => {
                        if let Some(bytes) = msg.bytes() {
                            sess.limits.charge(limits::packet_units(bytes.len()));
                            sess.on_message(&bytes);
                        } else if msg.text().is_some() {
                            let _ = ws.close(Some(1003), Some("binary frames only"));
                            exit = "text-frame";
                            break;
                        }
                    }
                    Either::Left(Some(Ok(WebsocketEvent::Close(_)))) => {
                        client_closed = true;
                        exit = "client-close";
                        break;
                    }
                    Either::Left(Some(Err(_))) => {
                        exit = "ws-error";
                        break;
                    }
                    Either::Left(None) => {
                        exit = "events-ended";
                        break;
                    }
                    Either::Right(()) => {
                        exit = if sess.limits.draining() { "drained" } else { "ended" };
                        break;
                    }
                }
                if sess.dead.get() {
                    exit = "send-failed";
                    break;
                }
            },
            Err(_) => {}
        }

        // 4. Teardown.
        sess.teardown();
        if client_closed {
            let _ = ws.close(Some(1000), Some("bye"));
        }
        if cfg!(debug_assertions) || sess.cfg.debug_stats {
            ::worker::console_log!(
                "[wisp] session end ({}): subrequests={} cpu_units={} token_high_water={} drained={}",
                exit,
                sess.limits.used(),
                sess.limits.cpu(),
                sess.pool.high_water(),
                sess.limits.draining()
            );
        }
    }

    async fn drain_task(sess: Rc<Session>) {
        sess.limits.drain_wake.notified().await;
        if sess.dead.get() {
            return;
        }
        // Not-yet-started streams (sniffing or queued) are refused now.
        let pending: Vec<u32> = sess
            .streams
            .borrow()
            .iter()
            .filter(|(_, s)| s.state != State::Active)
            .map(|(id, _)| *id)
            .collect();
        for sid in pending {
            sess.close_stream(sid, REASON_THROTTLED);
        }
        // Active streams get a grace period to finish.
        let deadline = now_ms() + DRAIN_GRACE_MS;
        while !sess.dead.get() && !sess.streams.borrow().is_empty() && now_ms() < deadline {
            sleep_ms(50).await;
        }
        if sess.dead.get() {
            return;
        }
        let rest: Vec<u32> = sess.streams.borrow().keys().copied().collect();
        for sid in rest {
            sess.close_stream(sid, REASON_THROTTLED);
        }
        let why = format!("draining: {}; reconnect", sess.limits.reason());
        let _ = sess.ws.close(Some(WS_DRAIN_CLOSE_CODE), Some(why.as_str()));
        sess.dead.set(true);
        sess.end.notify();
    }

    impl Session {
        /// Sends one packet as one binary message. Never sends after the session died.
        pub fn send(&self, pkt: &[u8]) -> bool {
            if self.dead.get() {
                return false;
            }
            self.limits.charge(limits::packet_units(pkt.len()));
            match self.ws.send_with_bytes(pkt) {
                Ok(()) => true,
                Err(_) => {
                    self.dead.set(true);
                    self.end.notify();
                    false
                }
            }
        }

        fn is_live(&self, sid: u32) -> bool {
            self.streams.borrow().contains_key(&sid)
        }

        /// Sends a pre-built DATA packet, but only while the stream is still open.
        pub fn send_stream_packet(&self, sid: u32, pkt: &[u8]) -> bool {
            self.is_live(sid) && self.send(pkt)
        }

        /// Sends `payload` as DATA packets of at most `MAX_DATA_PAYLOAD` bytes.
        pub fn send_data(&self, sid: u32, payload: &[u8]) -> bool {
            for piece in payload.chunks(MAX_DATA_PAYLOAD) {
                if !self.send_stream_packet(sid, &codec::data_packet(sid, piece)) {
                    return false;
                }
            }
            true
        }

        fn remove(&self, sid: u32) -> Option<Stream> {
            let s = self.streams.borrow_mut().remove(&sid)?;
            s.cancel.set(true);
            s.wake.notify();
            Some(s)
        }

        /// Server-initiated close: at most once per stream (removal is the `close_sent` flag),
        /// aborts any in-flight fetch; the owning head notices `cancel` and closes its socket.
        pub fn close_stream(&self, sid: u32, reason: u8) {
            if let Some(s) = self.remove(sid) {
                if let Some(ac) = s.abort {
                    ac.abort();
                }
                self.send(&codec::close_packet(sid, reason));
            }
        }

        /// Client-initiated close: cancel immediately, never echo a CLOSE.
        fn drop_stream(&self, sid: u32) {
            if let Some(s) = self.remove(sid) {
                if let Some(ac) = s.abort {
                    ac.abort();
                }
            }
        }

        pub fn set_state(&self, sid: u32, state: State) {
            if let Some(s) = self.streams.borrow_mut().get_mut(&sid) {
                s.state = state;
            }
        }

        pub fn set_abort(&self, sid: u32, ac: Option<AbortController>) -> bool {
            match self.streams.borrow_mut().get_mut(&sid) {
                Some(s) => {
                    s.abort = ac;
                    true
                }
                None => false,
            }
        }

        pub fn take_abort(&self, sid: u32) -> Option<AbortController> {
            self.streams.borrow_mut().get_mut(&sid)?.abort.take()
        }

        /// Takes the next client packet without acknowledging it (see `ack`).
        pub fn pop(&self, sid: u32) -> Pop {
            match self.streams.borrow_mut().get_mut(&sid) {
                None => Pop::Gone,
                Some(s) => match s.fifo.pop_front() {
                    Some(p) => Pop::Packet(p),
                    None => Pop::Empty,
                },
            }
        }

        /// Waits for the next client packet (no timeout). `None` once the stream is gone.
        pub async fn next_packet(&self, job: &Job) -> Option<Vec<u8>> {
            loop {
                match self.pop(job.sid) {
                    Pop::Packet(p) => return Some(p),
                    Pop::Gone => return None,
                    Pop::Empty => {}
                }
                if job.cancel.get() {
                    return None;
                }
                job.wake.notified().await;
            }
        }

        /// Waits for the next client packet for up to `idle_ms`.
        pub async fn recv_packet(&self, job: &Job, idle_ms: u64) -> Recv {
            match race(self.next_packet(job), sleep_ms(idle_ms)).await {
                Either::Left(Some(p)) => Recv::Packet(p),
                Either::Left(None) => Recv::Gone,
                Either::Right(()) => Recv::Idle,
            }
        }

        /// A popped packet has been handed upstream: release its buffer slot and, if the free
        /// window grew by at least half the buffer, send CONTINUE.
        pub fn ack(&self, sid: u32, len: usize) {
            let pkt = {
                let mut map = self.streams.borrow_mut();
                let Some(s) = map.get_mut(&sid) else { return };
                s.queued_packets = s.queued_packets.saturating_sub(1);
                s.queued_bytes = s.queued_bytes.saturating_sub(len);
                continue_due(self.cfg.buffer_packets, s.queued_packets, &mut s.credit)
                    .map(|v| codec::continue_packet(sid, v))
            };
            if let Some(p) = pkt {
                self.send(&p);
            }
        }

        /// Queues a job for a head. Queue full → CLOSE 0x49.
        pub fn enqueue(&self, job: Job, q: Queue) {
            let sid = job.sid;
            self.set_state(sid, State::Queued);
            let r = match q {
                Queue::Fetch => self.pool.fetch_tx.try_send(job).is_ok(),
                Queue::Connect => self.pool.connect_tx.try_send(job).is_ok(),
            };
            if !r {
                self.close_stream(sid, REASON_THROTTLED);
            }
        }

        /// Head-side admission: cancelled → skip; waited too long → 0x43; budget gone → 0x49.
        pub fn admit(&self, job: &Job) -> bool {
            if job.cancel.get() {
                return false;
            }
            if now_ms().saturating_sub(job.queued_at) > QUEUE_WAIT_MS {
                self.close_stream(job.sid, REASON_TIMEOUT);
                return false;
            }
            if !self.limits.can_reserve() {
                self.close_stream(job.sid, REASON_THROTTLED);
                return false;
            }
            self.limits.charge(limits::UNITS_DISPATCH);
            true
        }

        fn job_for(&self, sid: u32, replay: Vec<u8>, resumed: bool) -> Option<Job> {
            let map = self.streams.borrow();
            let s = map.get(&sid)?;
            Some(Job {
                sid,
                host: s.host.clone(),
                port: s.port,
                replay,
                queued_at: now_ms(),
                cancel: s.cancel.clone(),
                wake: s.wake.clone(),
                resumed,
            })
        }

        pub fn requeue(&self, job: Job, replay: Vec<u8>, q: Queue) {
            if job.cancel.get() {
                return;
            }
            let job = Job {
                replay,
                queued_at: now_ms(),
                ..job
            };
            self.enqueue(job, q);
        }

        fn on_message(self: &Rc<Self>, bytes: &[u8]) {
            let Some(f) = codec::decode(bytes) else {
                return; // shorter than 5 bytes: ignore
            };
            match f.kind {
                PKT_CONNECT => self.on_connect(f.sid, f.payload),
                PKT_DATA => self.on_data(f.sid, f.payload),
                PKT_CLOSE => self.drop_stream(f.sid),
                PKT_CONTINUE => {} // not meaningful client → server in v1
                _ => {}            // unknown (e.g. Wisp v2 INFO 0x05): ignore, never answer
            }
        }

        /// CONNECT validation in the exact order of PORTING §6.5. Each failure sends one CLOSE
        /// and allocates no state.
        fn on_connect(self: &Rc<Self>, sid: u32, payload: &[u8]) {
            // 1. too short / not UTF-8
            let Some(c) = codec::decode_connect(payload) else {
                self.send(&codec::close_packet(sid, REASON_INVALID));
                return;
            };
            let Ok(host) = std::str::from_utf8(c.host) else {
                self.send(&codec::close_packet(sid, REASON_INVALID));
                return;
            };
            // 2. UDP: no state, no queueing, no subrequest.
            if c.stream_type == STREAM_UDP {
                self.send(&codec::close_packet(sid, CLOSE_NOT_ALLOWED));
                return;
            }
            // 3. unknown stream type
            if c.stream_type != STREAM_TCP {
                self.send(&codec::close_packet(sid, REASON_INVALID));
                return;
            }
            // 4. port / hostname shape
            if c.port == 0 || !policy::host_shape_ok(host) {
                self.send(&codec::close_packet(sid, REASON_INVALID));
                return;
            }
            // 5. policy
            let host = policy::normalize(host);
            match policy::check(&host, c.port) {
                Ok(()) => {}
                Err(reason) => {
                    self.send(&codec::close_packet(sid, reason));
                    return;
                }
            }
            // 6. duplicate live stream: ignore, don't disturb it
            if self.is_live(sid) {
                return;
            }
            // 7. draining / budget exhausted
            if self.dead.get() || !self.limits.can_reserve() {
                self.send(&codec::close_packet(sid, REASON_THROTTLED));
                return;
            }

            let sniffing = c.port == 80 || c.port == 443;
            let stream = Stream {
                state: if sniffing { State::Sniffing } else { State::Queued },
                host: Rc::from(host.as_str()),
                port: c.port,
                fifo: VecDeque::new(),
                queued_packets: 0,
                queued_bytes: 0,
                credit: self.cfg.buffer_packets,
                cancel: Rc::new(Cell::new(false)),
                wake: Notify::default(),
                abort: None,
                park_gen: 0,
            };
            let cancel = stream.cancel.clone();
            self.streams.borrow_mut().insert(sid, stream);

            if sniffing {
                // Hold until the first DATA bytes arrive; nothing is spent before then.
                let sess = self.clone();
                wasm_bindgen_futures::spawn_local(async move {
                    sleep_ms(SNIFF_WAIT_MS).await;
                    if !cancel.get() && !sess.dead.get() {
                        sess.try_sniff(sid, true);
                    }
                });
            } else if let Some(job) = self.job_for(sid, Vec::new(), false) {
                self.enqueue(job, Queue::Connect);
            }
        }

        fn on_data(self: &Rc<Self>, sid: u32, payload: &[u8]) {
            let buf = self.cfg.buffer_packets;
            let (overrun, state, cont) = {
                let mut map = self.streams.borrow_mut();
                let Some(s) = map.get_mut(&sid) else {
                    return; // unknown or closed stream: ignore silently
                };
                s.credit = s.credit.saturating_sub(1);
                if payload.is_empty() {
                    // Consumes window but carries nothing: acknowledge at once.
                    let c = continue_due(buf, s.queued_packets, &mut s.credit);
                    (false, State::Active, c)
                } else {
                    s.queued_packets += 1;
                    s.queued_bytes += payload.len();
                    s.fifo.push_back(payload.to_vec());
                    s.wake.notify();
                    let over = s.queued_packets > buf || s.queued_bytes > MAX_STREAM_QUEUED_BYTES;
                    (over, s.state, None)
                }
            };
            if let Some(v) = cont {
                self.send(&codec::continue_packet(sid, v));
            }
            if overrun {
                self.close_stream(sid, REASON_THROTTLED);
            } else if state == State::Sniffing {
                self.try_sniff(sid, false);
            } else if state == State::Parked {
                if let Some(job) = self.job_for(sid, Vec::new(), true) {
                    self.enqueue(job, Queue::Fetch);
                }
            }
        }

        /// True when the stream has client bytes waiting in its FIFO.
        pub fn has_pending(&self, sid: u32) -> bool {
            self.streams.borrow().get(&sid).is_some_and(|s| !s.fifo.is_empty())
        }

        /// Releases the head of an idle keep-alive HTTP stream. The stream stays open; new DATA
        /// re-queues it, and it is closed with 0x47 after STREAM_IDLE_MS without a request.
        pub fn park(self: &Rc<Self>, sid: u32) {
            let gen = {
                let mut map = self.streams.borrow_mut();
                let Some(s) = map.get_mut(&sid) else { return };
                s.state = State::Parked;
                s.park_gen = s.park_gen.wrapping_add(1);
                s.park_gen
            };
            let sess = self.clone();
            wasm_bindgen_futures::spawn_local(async move {
                sleep_ms(STREAM_IDLE_MS).await;
                let still = sess
                    .streams
                    .borrow()
                    .get(&sid)
                    .is_some_and(|s| s.state == State::Parked && s.park_gen == gen);
                if still && !sess.dead.get() {
                    sess.close_stream(sid, REASON_DATA_TIMEOUT);
                }
            });
        }

        fn try_sniff(&self, sid: u32, timed_out: bool) {
            let verdict = {
                let map = self.streams.borrow();
                let Some(s) = map.get(&sid) else { return };
                if s.state != State::Sniffing {
                    return;
                }
                let mut head = Vec::with_capacity(SNIFF_BYTES);
                for p in &s.fifo {
                    let take = (SNIFF_BYTES - head.len()).min(p.len());
                    head.extend_from_slice(&p[..take]);
                    if head.len() >= SNIFF_BYTES {
                        break;
                    }
                }
                match sniff::classify(&head) {
                    Verdict::NeedMore if timed_out => Verdict::Raw,
                    v => v,
                }
            };
            let q = match verdict {
                Verdict::NeedMore => return,
                Verdict::Http => Queue::Fetch,
                Verdict::Raw => Queue::Connect,
            };
            // Buffered bytes stay in the FIFO and are drained first by whichever head runs it.
            if let Some(job) = self.job_for(sid, Vec::new(), false) {
                self.enqueue(job, q);
            }
        }

        /// Session death: cancel every stream, close the queues so heads exit, drop all state.
        fn teardown(&self) {
            self.dead.set(true);
            let streams: Vec<Stream> = self.streams.borrow_mut().drain().map(|(_, s)| s).collect();
            for s in streams {
                s.cancel.set(true);
                s.wake.notify();
                if let Some(ac) = s.abort {
                    ac.abort();
                }
            }
            self.pool.close();
            self.limits.drain_wake.notify();
            self.end.notify();
        }
    }

    /// CONTINUE rule. Returns the window to advertise when the free window has grown by at
    /// least half the buffer, and accounts for it in `credit`.
    ///
    /// `credit` bounds what the client may still send (including in-flight packets), so the
    /// advertised value `buf − queued − credit` never overstates capacity (it is ≤ the spec's
    /// `buf − still_queued`) and a compliant client can never overrun the FIFO.
    pub fn continue_due(buf: u32, queued: u32, credit: &mut u32) -> Option<u32> {
        let free = buf.saturating_sub(queued.saturating_add(*credit));
        if free >= (buf / 2).max(1) {
            *credit += free;
            Some(free)
        } else {
            None
        }
    }

    /// Destination policy (PORTING §6.5 step 4–5).
    pub mod policy {
        use super::super::consts::*;

        pub fn host_shape_ok(host: &str) -> bool {
            !host.is_empty()
                && host.len() <= 253
                && !host.chars().any(|c| c.is_whitespace() || c.is_control())
        }

        /// Lowercase, strip IPv6 brackets and one trailing dot.
        pub fn normalize(host: &str) -> String {
            let h = host.trim_start_matches('[').trim_end_matches(']');
            let h = h.strip_suffix('.').unwrap_or(h);
            h.to_ascii_lowercase()
        }

        pub fn check(host: &str, port: u16) -> Result<(), u8> {
            if port == 25 {
                return Err(REASON_BLOCKED);
            }
            if host == "localhost" || host.ends_with(".localhost") || host.ends_with(".internal") {
                return Err(REASON_BLOCKED);
            }
            if let Some(v4) = parse_ipv4(host) {
                return if is_private_v4(v4) { Err(REASON_BLOCKED) } else { Ok(()) };
            }
            if host.contains(':') {
                return match parse_ipv6(host) {
                    Some(v6) if is_private_v6(&v6) => Err(REASON_BLOCKED),
                    Some(_) => Ok(()),
                    None => Err(REASON_INVALID),
                };
            }
            Ok(())
        }

        pub fn is_private_v4(o: [u8; 4]) -> bool {
            let [a, b, _, _] = o;
            a == 0 // "this" network
                || a == 10
                || a == 127 // loopback
                || (a == 100 && (64..=127).contains(&b)) // CGNAT 100.64/10
                || (a == 169 && b == 254) // link-local
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || (a == 192 && b == 0) // 192.0.0/24 (incl. 192.0.0.0/29 IETF)
                || (a == 198 && (18..=19).contains(&b)) // benchmarking
                || a >= 224 // multicast + reserved + broadcast
        }

        pub fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
            let mut out = [0u8; 4];
            let mut it = s.split('.');
            for slot in out.iter_mut() {
                let part = it.next()?;
                if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                let v: u32 = part.parse().ok()?;
                if v > 255 {
                    return None;
                }
                *slot = v as u8;
            }
            if it.next().is_some() {
                return None;
            }
            Some(out)
        }

        pub fn parse_ipv6(s: &str) -> Option<[u16; 8]> {
            let s = s.split('%').next()?; // drop zone id
            // Embedded IPv4 tail (e.g. ::ffff:10.0.0.1).
            let (s, tail4) = match s.rfind(':') {
                Some(i) if s[i + 1..].contains('.') => (&s[..i + 1], Some(parse_ipv4(&s[i + 1..])?)),
                _ => (s, None),
            };
            let owned;
            let s = if tail4.is_some() {
                // Replace the v4 tail with a placeholder group pair so the rest parses uniformly.
                owned = format!("{s}0:0");
                owned.as_str()
            } else {
                s
            };
            let parse_groups = |part: &str| -> Option<Vec<u16>> {
                if part.is_empty() {
                    return Some(Vec::new());
                }
                part.split(':')
                    .map(|g| {
                        if g.is_empty() || g.len() > 4 {
                            None
                        } else {
                            u16::from_str_radix(g, 16).ok()
                        }
                    })
                    .collect()
            };
            let mut out = [0u16; 8];
            match s.split_once("::") {
                Some((h, t)) => {
                    let left = parse_groups(h)?;
                    let right = parse_groups(t)?;
                    if left.len() + right.len() > 7 {
                        return None;
                    }
                    out[..left.len()].copy_from_slice(&left);
                    out[8 - right.len()..].copy_from_slice(&right);
                }
                None => {
                    let all = parse_groups(s)?;
                    if all.len() != 8 {
                        return None;
                    }
                    out.copy_from_slice(&all);
                }
            }
            if let Some([a, b, c, d]) = tail4 {
                out[6] = u16::from_be_bytes([a, b]);
                out[7] = u16::from_be_bytes([c, d]);
            }
            Some(out)
        }

        pub fn is_private_v6(g: &[u16; 8]) -> bool {
            let unspecified_or_loopback = g[..7].iter().all(|&x| x == 0) && g[7] <= 1;
            let unique_local = (g[0] & 0xfe00) == 0xfc00; // fc00::/7
            let link_local = (g[0] & 0xffc0) == 0xfe80; // fe80::/10
            let multicast = (g[0] & 0xff00) == 0xff00;
            let v4 = [(g[6] >> 8) as u8, g[6] as u8, (g[7] >> 8) as u8, g[7] as u8];
            let mapped = g[..5].iter().all(|&x| x == 0) && g[5] == 0xffff && is_private_v4(v4);
            let compat = g[..6].iter().all(|&x| x == 0) && g[6] != 0 && is_private_v4(v4);
            unspecified_or_loopback || unique_local || link_local || multicast || mapped || compat
        }
    }
}

// ---------------------------------------------------------------------------------------------
/// Fetch head: plaintext HTTP/1.x over `fetch()` (PORTING §6.9).
pub mod fetch_head {
    use super::codec;
    use super::consts::*;
    use super::errors;
    use super::limits::UNITS_HTTP_HEAD;
    use super::pool::Job;
    use super::session::{Queue, Recv, Session, State};
    use super::util::{race, sleep_ms, yield_now};
    use ::worker::{AbortController, Fetch, Headers, Method, Request, RequestInit, RequestRedirect};
    use futures_util::future::Either;
    use futures_util::StreamExt;
    use std::rc::Rc;

    pub async fn run(sess: Rc<Session>) {
        while let Ok(job) = sess.pool.fetch_rx.recv().await {
            if sess.dead.get() {
                break;
            }
            if !sess.admit(&job) {
                continue;
            }
            sess.set_state(job.sid, State::Active);
            match serve(&sess, &job).await {
                // Demote: replay every buffered byte as raw passthrough.
                Outcome::Demote(replay) => sess.requeue(job, replay, Queue::Connect),
                Outcome::Park => sess.park(job.sid),
                Outcome::Done => {}
            }
        }
    }

    /// Hop-by-hop request headers, plus those the runtime sets itself.
    const DROP_REQ: [&str; 11] = [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authorization",
        "proxy-authenticate",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length",
    ];

    /// Response headers that must not be forwarded (framing is rebuilt; the body is decoded).
    const DROP_RESP: [&str; 10] = [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "content-encoding",
    ];

    pub mod http_in {
        use super::super::consts::*;

        pub struct Parsed {
            pub method: String,
            pub target: String,
            /// 0 for HTTP/1.0, 1 for HTTP/1.1.
            pub version: u8,
            pub headers: Vec<(String, String)>,
            pub head_len: usize,
        }

        pub enum Head {
            Complete(Parsed),
            Partial,
            TooLarge,
            Bad,
        }

        pub fn parse_head(buf: &[u8]) -> Head {
            let mut hdrs = [httparse::EMPTY_HEADER; 128];
            let mut req = httparse::Request::new(&mut hdrs);
            match req.parse(buf) {
                Ok(httparse::Status::Complete(n)) => {
                    if n > MAX_HEADER_BYTES {
                        return Head::TooLarge;
                    }
                    let headers = req
                        .headers
                        .iter()
                        .map(|h| {
                            (h.name.to_ascii_lowercase(), String::from_utf8_lossy(h.value).into_owned())
                        })
                        .collect();
                    Head::Complete(Parsed {
                        method: req.method.unwrap_or("").to_string(),
                        target: req.path.unwrap_or("").to_string(),
                        version: req.version.unwrap_or(1),
                        headers,
                        head_len: n,
                    })
                }
                Ok(httparse::Status::Partial) => {
                    if buf.len() > MAX_HEADER_BYTES {
                        Head::TooLarge
                    } else {
                        Head::Partial
                    }
                }
                Err(httparse::Error::TooManyHeaders) => Head::TooLarge,
                Err(_) => Head::Bad,
            }
        }

        #[derive(Debug, PartialEq, Eq)]
        pub enum Framing {
            None,
            Length(usize),
            Chunked,
        }

        pub enum Plan {
            /// Serve through `fetch()`.
            Fetch { framing: Framing, close: bool, expect_continue: bool },
            /// Upgrade / CONNECT / unsupported framing → raw passthrough (if nothing sent yet).
            Unsupported,
            /// Malformed framing headers.
            Bad,
            /// Declared body larger than `MAX_REQUEST_BODY_BYTES`.
            TooLarge,
        }

        pub fn has_token(value: &str, token: &str) -> bool {
            value.split(',').any(|t| t.trim().eq_ignore_ascii_case(token))
        }

        pub fn header<'a>(p: &'a Parsed, name: &str) -> impl Iterator<Item = &'a str> + 'a {
            let name = name.to_string();
            p.headers.iter().filter(move |(k, _)| *k == name).map(|(_, v)| v.as_str())
        }

        pub fn plan(p: &Parsed) -> Plan {
            const SUPPORTED: [&str; 7] = ["GET", "POST", "PUT", "HEAD", "DELETE", "OPTIONS", "PATCH"];
            if !SUPPORTED.contains(&p.method.as_str()) {
                return Plan::Unsupported; // incl. CONNECT
            }
            let connection: Vec<&str> = header(p, "connection").collect();
            if header(p, "upgrade").next().is_some() || connection.iter().any(|v| has_token(v, "upgrade")) {
                return Plan::Unsupported;
            }
            let close = p.version == 0 || connection.iter().any(|v| has_token(v, "close"));
            let te: Vec<&str> = header(p, "transfer-encoding").collect();
            let cl: Vec<&str> = header(p, "content-length").collect();
            let framing = if !te.is_empty() {
                if !cl.is_empty() {
                    return Plan::Unsupported; // ambiguous framing: never guess
                }
                let codings: Vec<String> = te
                    .iter()
                    .flat_map(|v| v.split(','))
                    .map(|t| t.trim().to_ascii_lowercase())
                    .filter(|t| !t.is_empty())
                    .collect();
                if codings != ["chunked"] {
                    return Plan::Unsupported;
                }
                Framing::Chunked
            } else if !cl.is_empty() {
                let mut n: Option<u64> = None;
                for v in cl.iter().flat_map(|v| v.split(',')) {
                    let v = v.trim();
                    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                        return Plan::Bad;
                    }
                    let x: u64 = match v.parse() {
                        Ok(x) => x,
                        Err(_) => return Plan::TooLarge,
                    };
                    if n.is_some_and(|n| n != x) {
                        return Plan::Bad;
                    }
                    n = Some(x);
                }
                let n = n.unwrap_or(0);
                if n > MAX_REQUEST_BODY_BYTES as u64 {
                    return Plan::TooLarge;
                }
                if n == 0 {
                    Framing::None
                } else {
                    Framing::Length(n as usize)
                }
            } else {
                Framing::None
            };
            if (p.method == "GET" || p.method == "HEAD") && framing != Framing::None {
                return Plan::Unsupported; // fetch() rejects bodies on GET/HEAD
            }
            let expect_continue = header(p, "expect").any(|v| v.trim().eq_ignore_ascii_case("100-continue"));
            Plan::Fetch { framing, close, expect_continue }
        }

        /// Path + query for the fetch URL. `None` if the target is unusable.
        pub fn request_path(target: &str) -> Option<String> {
            if target.starts_with('/') {
                return Some(target.to_string());
            }
            if target == "*" {
                return Some("/".to_string());
            }
            let lower = target.to_ascii_lowercase();
            if lower.starts_with("http://") || lower.starts_with("https://") {
                let rest = &target[target.find("://")? + 3..];
                return Some(match rest.find('/') {
                    Some(i) => rest[i..].to_string(),
                    None => "/".to_string(),
                });
            }
            None
        }

        /// `scheme://host[:port]` + path, built from the CONNECT destination (never `Host`).
        pub fn build_url(host: &str, port: u16, path: &str) -> String {
            let scheme = if port == 443 { "https" } else { "http" };
            let default = if port == 443 { 443 } else { 80 };
            let h = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
            if port == default {
                format!("{scheme}://{h}{path}")
            } else {
                format!("{scheme}://{h}:{port}{path}")
            }
        }

        #[derive(Debug, PartialEq, Eq)]
        pub enum ChunkErr {
            Bad,
            TooLarge,
        }

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum CState {
            Size,
            Data(usize),
            DataEnd,
            Trailers,
            Done,
        }

        /// Resumable `Transfer-Encoding: chunked` decoder (fed the same growing buffer).
        pub struct Chunked {
            pos: usize,
            state: CState,
            pub out: Vec<u8>,
        }

        impl Default for Chunked {
            fn default() -> Self {
                Chunked { pos: 0, state: CState::Size, out: Vec::new() }
            }
        }

        fn find_crlf(b: &[u8]) -> Option<usize> {
            b.windows(2).position(|w| w == b"\r\n")
        }

        impl Chunked {
            /// Returns `Ok(Some(consumed))` when the body (incl. trailers) is complete.
            pub fn feed(&mut self, buf: &[u8], max: usize) -> Result<Option<usize>, ChunkErr> {
                loop {
                    let rest = &buf[self.pos..];
                    match self.state {
                        CState::Done => return Ok(Some(self.pos)),
                        CState::Size => {
                            let Some(i) = find_crlf(rest) else {
                                return if rest.len() > 1024 { Err(ChunkErr::Bad) } else { Ok(None) };
                            };
                            let line = std::str::from_utf8(&rest[..i]).map_err(|_| ChunkErr::Bad)?;
                            let size_str = line.split(';').next().unwrap_or("").trim();
                            if size_str.is_empty() || size_str.len() > 8 {
                                return Err(ChunkErr::Bad);
                            }
                            let size = usize::from_str_radix(size_str, 16).map_err(|_| ChunkErr::Bad)?;
                            self.pos += i + 2;
                            if size == 0 {
                                self.state = CState::Trailers;
                            } else {
                                if self.out.len() + size > max {
                                    return Err(ChunkErr::TooLarge);
                                }
                                self.state = CState::Data(size);
                            }
                        }
                        CState::Data(left) => {
                            if rest.is_empty() {
                                return Ok(None);
                            }
                            let take = left.min(rest.len());
                            self.out.extend_from_slice(&rest[..take]);
                            self.pos += take;
                            self.state = if take == left { CState::DataEnd } else { CState::Data(left - take) };
                        }
                        CState::DataEnd => {
                            if rest.len() < 2 {
                                return Ok(None);
                            }
                            if &rest[..2] != b"\r\n" {
                                return Err(ChunkErr::Bad);
                            }
                            self.pos += 2;
                            self.state = CState::Size;
                        }
                        CState::Trailers => {
                            if rest.len() >= 2 && &rest[..2] == b"\r\n" {
                                self.pos += 2;
                                self.state = CState::Done;
                                continue;
                            }
                            match find_crlf(rest) {
                                Some(i) => self.pos += i + 2, // skip one trailer line
                                None => {
                                    return if rest.len() > MAX_HEADER_BYTES { Err(ChunkErr::Bad) } else { Ok(None) }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    pub mod http_out {
        use super::DROP_RESP;
        use ::worker::Headers;

        pub fn reason(code: u16) -> &'static str {
            match code {
                100 => "Continue",
                101 => "Switching Protocols",
                200 => "OK",
                201 => "Created",
                202 => "Accepted",
                203 => "Non-Authoritative Information",
                204 => "No Content",
                205 => "Reset Content",
                206 => "Partial Content",
                207 => "Multi-Status",
                300 => "Multiple Choices",
                301 => "Moved Permanently",
                302 => "Found",
                303 => "See Other",
                304 => "Not Modified",
                307 => "Temporary Redirect",
                308 => "Permanent Redirect",
                400 => "Bad Request",
                401 => "Unauthorized",
                402 => "Payment Required",
                403 => "Forbidden",
                404 => "Not Found",
                405 => "Method Not Allowed",
                406 => "Not Acceptable",
                407 => "Proxy Authentication Required",
                408 => "Request Timeout",
                409 => "Conflict",
                410 => "Gone",
                411 => "Length Required",
                412 => "Precondition Failed",
                413 => "Content Too Large",
                414 => "URI Too Long",
                415 => "Unsupported Media Type",
                416 => "Range Not Satisfiable",
                417 => "Expectation Failed",
                418 => "I'm a teapot",
                421 => "Misdirected Request",
                422 => "Unprocessable Content",
                425 => "Too Early",
                426 => "Upgrade Required",
                428 => "Precondition Required",
                429 => "Too Many Requests",
                431 => "Request Header Fields Too Large",
                451 => "Unavailable For Legal Reasons",
                500 => "Internal Server Error",
                501 => "Not Implemented",
                502 => "Bad Gateway",
                503 => "Service Unavailable",
                504 => "Gateway Timeout",
                505 => "HTTP Version Not Supported",
                _ => "Unknown",
            }
        }

        fn clean(v: &str) -> String {
            v.chars().map(|c| if c == '\r' || c == '\n' || c == '\0' { ' ' } else { c }).collect()
        }

        /// Status line + headers. Framing headers are rebuilt; each Set-Cookie stays separate.
        pub fn encode_head(status: u16, headers: &Headers, keep_length: bool, chunked: bool, close: bool) -> Vec<u8> {
            let mut out = format!("HTTP/1.1 {} {}\r\n", status, reason(status));
            for (k, v) in headers.entries() {
                let k = k.to_ascii_lowercase();
                if k == "set-cookie" || DROP_RESP.contains(&k.as_str()) || (k == "content-length" && !keep_length) {
                    continue;
                }
                out.push_str(&k);
                out.push_str(": ");
                out.push_str(&clean(&v));
                out.push_str("\r\n");
            }
            for c in headers.get_all("set-cookie").unwrap_or_default() {
                out.push_str("set-cookie: ");
                out.push_str(&clean(&c));
                out.push_str("\r\n");
            }
            if chunked {
                out.push_str("transfer-encoding: chunked\r\n");
            }
            if close {
                out.push_str("connection: close\r\n");
            }
            out.push_str("\r\n");
            out.into_bytes()
        }

        /// A locally generated, body-less response (100/413/431/400/501).
        pub fn simple(status: u16, close: bool) -> Vec<u8> {
            let mut s = format!("HTTP/1.1 {} {}\r\ncontent-length: 0\r\n", status, reason(status));
            if close {
                s.push_str("connection: close\r\n");
            }
            s.push_str("\r\n");
            s.into_bytes()
        }
    }

    async fn cancelled(job: &Job) {
        while !job.cancel.get() {
            job.wake.notified().await;
        }
    }

    enum Outcome {
        Done,
        Demote(Vec<u8>),
        Park,
    }

    /// Serves sequential HTTP/1.x requests on one stream: `Demote` hands the stream to raw
    /// passthrough (only before anything was sent downstream); `Park` releases the head while a
    /// keep-alive stream is idle.
    async fn serve(sess: &Rc<Session>, job: &Job) -> Outcome {
        use http_in::{Framing, Head, Plan};
        let sid = job.sid;
        let mut buf: Vec<u8> = job.replay.clone();
        let mut responded = job.resumed;

        loop {
            // ---- request head --------------------------------------------------------------
            let parsed = loop {
                if !buf.is_empty() {
                    match http_in::parse_head(&buf) {
                        Head::Complete(p) => break p,
                        Head::Partial => {}
                        Head::TooLarge => {
                            sess.send_data(sid, &http_out::simple(431, true));
                            sess.close_stream(sid, REASON_VOLUNTARY);
                            return Outcome::Done;
                        }
                        Head::Bad => {
                            if !responded {
                                return Outcome::Demote(buf);
                            }
                            sess.send_data(sid, &http_out::simple(400, true));
                            sess.close_stream(sid, REASON_VOLUNTARY);
                            return Outcome::Done;
                        }
                    }
                }
                match sess.recv_packet(job, STREAM_IDLE_MS).await {
                    Recv::Packet(p) => {
                        buf.extend_from_slice(&p);
                        sess.ack(sid, p.len()); // consumed into the HTTP request
                    }
                    Recv::Gone => return Outcome::Done,
                    Recv::Idle => {
                        sess.close_stream(sid, REASON_DATA_TIMEOUT);
                        return Outcome::Done;
                    }
                }
            };
            sess.limits.charge(UNITS_HTTP_HEAD);

            let (framing, close, expect_continue) = match http_in::plan(&parsed) {
                Plan::Fetch { framing, close, expect_continue } => (framing, close, expect_continue),
                Plan::Unsupported if !responded => return Outcome::Demote(buf),
                Plan::Unsupported => {
                    sess.send_data(sid, &http_out::simple(501, true));
                    sess.close_stream(sid, REASON_VOLUNTARY);
                    return Outcome::Done;
                }
                Plan::Bad if !responded => return Outcome::Demote(buf),
                Plan::Bad => {
                    sess.send_data(sid, &http_out::simple(400, true));
                    sess.close_stream(sid, REASON_VOLUNTARY);
                    return Outcome::Done;
                }
                Plan::TooLarge => {
                    sess.send_data(sid, &http_out::simple(413, true));
                    sess.close_stream(sid, REASON_VOLUNTARY);
                    return Outcome::Done;
                }
            };
            let Some(path) = http_in::request_path(&parsed.target) else {
                if !responded {
                    return Outcome::Demote(buf);
                }
                sess.send_data(sid, &http_out::simple(400, true));
                sess.close_stream(sid, REASON_VOLUNTARY);
                return Outcome::Done;
            };

            // ---- request body --------------------------------------------------------------
            let head_len = parsed.head_len;
            let body_complete = match framing {
                Framing::None => true,
                Framing::Length(n) => buf.len() >= head_len + n,
                Framing::Chunked => false,
            };
            if expect_continue && !body_complete {
                sess.send_data(sid, b"HTTP/1.1 100 Continue\r\n\r\n");
                responded = true;
            }
            let mut chunked = http_in::Chunked::default();
            let body: Vec<u8> = loop {
                let done = match framing {
                    Framing::None => Some(Vec::new()),
                    Framing::Length(n) => (buf.len() >= head_len + n).then(|| buf[head_len..head_len + n].to_vec()),
                    Framing::Chunked => match chunked.feed(&buf[head_len..], MAX_REQUEST_BODY_BYTES) {
                        Ok(Some(_)) => Some(std::mem::take(&mut chunked.out)),
                        Ok(None) => None,
                        Err(http_in::ChunkErr::TooLarge) => {
                            sess.send_data(sid, &http_out::simple(413, true));
                            sess.close_stream(sid, REASON_VOLUNTARY);
                            return Outcome::Done;
                        }
                        Err(http_in::ChunkErr::Bad) => {
                            sess.send_data(sid, &http_out::simple(400, true));
                            sess.close_stream(sid, REASON_VOLUNTARY);
                            return Outcome::Done;
                        }
                    },
                };
                if let Some(b) = done {
                    break b;
                }
                match sess.recv_packet(job, STREAM_IDLE_MS).await {
                    Recv::Packet(p) => {
                        buf.extend_from_slice(&p);
                        sess.ack(sid, p.len());
                    }
                    Recv::Gone => return Outcome::Done,
                    Recv::Idle => {
                        sess.close_stream(sid, REASON_DATA_TIMEOUT);
                        return Outcome::Done;
                    }
                }
            };
            let consumed = match framing {
                Framing::None => head_len,
                Framing::Length(n) => head_len + n,
                Framing::Chunked => head_len + chunked.feed(&buf[head_len..], usize::MAX).ok().flatten().unwrap_or(0),
            };
            buf.drain(..consumed.min(buf.len()));

            // ---- build the fetch -----------------------------------------------------------
            let url = http_in::build_url(&job.host, job.port, &path);
            let headers = Headers::new();
            let named_by_connection: Vec<String> = http_in::header(&parsed, "connection")
                .flat_map(|v| v.split(','))
                .map(|t| t.trim().to_ascii_lowercase())
                .collect();
            for (k, v) in &parsed.headers {
                if DROP_REQ.contains(&k.as_str())
                    || k.starts_with("proxy-")
                    || k == "expect"
                    || named_by_connection.iter().any(|c| c == k)
                {
                    continue;
                }
                let _ = headers.append(k, v);
            }
            let is_head = parsed.method == "HEAD";
            let mut init = RequestInit::new();
            init.with_method(Method::from(parsed.method.clone()))
                .with_headers(headers)
                .with_redirect(RequestRedirect::Manual); // client sees 3xx; no extra subrequests
            if !body.is_empty() {
                let arr = ::worker::js_sys::Uint8Array::from(body.as_slice());
                init.with_body(Some(arr.into()));
            }
            let req = match Request::new_with_init(&url, &init) {
                Ok(r) => r,
                Err(_) => {
                    if !responded {
                        return Outcome::Demote(std::mem::take(&mut buf)); // unusable as fetch: raw instead
                    }
                    sess.close_stream(sid, REASON_INVALID);
                    return Outcome::Done;
                }
            };
            drop(body);

            // ---- token + subrequest ---------------------------------------------------------
            let token = match race(sess.pool.acquire(), cancelled(job)).await {
                Either::Left(Some(t)) => t,
                _ => return Outcome::Done,
            };
            if !sess.limits.reserve() {
                sess.close_stream(sid, REASON_THROTTLED);
                return Outcome::Done;
            }
            let ac = AbortController::default();
            let signal = ac.signal();
            if !sess.set_abort(sid, Some(ac)) {
                return Outcome::Done;
            }
            let fetch = Fetch::Request(req);
            let res = race(fetch.send_with_signal(&signal), race(cancelled(job), sleep_ms(STREAM_IDLE_MS))).await;
            let mut resp = match res {
                Either::Left(Ok(r)) => r,
                Either::Left(Err(e)) => {
                    drop(token);
                    let msg = e.to_string();
                    if errors::is_subrequest_limit(&msg) {
                        sess.limits.start_drain("subrequest budget exhausted");
                    }
                    sess.close_stream(sid, errors::map(&msg));
                    return Outcome::Done;
                }
                Either::Right(Either::Left(())) => return Outcome::Done, // client closed; fetch aborted
                Either::Right(Either::Right(())) => {
                    sess.close_stream(sid, REASON_DATA_TIMEOUT);
                    return Outcome::Done;
                }
            };
            // Response headers arrived: the platform stops counting this connection here.
            drop(token);

            // ---- response out --------------------------------------------------------------
            let status = resp.status_code();
            let no_body = is_head || (100..200).contains(&status) || status == 204 || status == 304;
            let close_after = close || parsed.version == 0;
            let chunked_out = !no_body && parsed.version == 1;
            sess.limits.charge(UNITS_HTTP_HEAD);
            let head = http_out::encode_head(status, resp.headers(), is_head, chunked_out, close_after);
            if !sess.send_data(sid, &head) {
                return Outcome::Done;
            }
            responded = true;

            if !no_body {
                if let Ok(mut body) = resp.stream() {
                    loop {
                        let next = race(body.next(), race(cancelled(job), sleep_ms(STREAM_IDLE_MS))).await;
                        match next {
                            Either::Left(Some(Ok(bytes))) => {
                                let step = if chunked_out { MAX_DATA_PAYLOAD - 16 } else { MAX_DATA_PAYLOAD };
                                for piece in bytes.chunks(step) {
                                    let pkt = if chunked_out {
                                        codec::chunk_packet(sid, piece)
                                    } else {
                                        codec::data_packet(sid, piece)
                                    };
                                    if !sess.send_stream_packet(sid, &pkt) {
                                        return Outcome::Done;
                                    }
                                    yield_now().await;
                                }
                            }
                            Either::Left(Some(Err(_))) => {
                                // A truncated chunked body can't be repaired.
                                sess.close_stream(sid, REASON_NETWORK_ERROR);
                                return Outcome::Done;
                            }
                            Either::Left(None) => break,
                            Either::Right(Either::Left(())) => return Outcome::Done,
                            Either::Right(Either::Right(())) => {
                                sess.close_stream(sid, REASON_DATA_TIMEOUT);
                                return Outcome::Done;
                            }
                        }
                    }
                }
                if chunked_out && !sess.send_data(sid, b"0\r\n\r\n") {
                    return Outcome::Done;
                }
            }
            drop(sess.take_abort(sid)); // completed: forget the controller without aborting

            if close_after {
                sess.close_stream(sid, REASON_VOLUNTARY);
                return Outcome::Done;
            }
            // Keep-alive: the next request on this stream is served strictly sequentially. With
            // nothing buffered, release the head instead of holding it while the client idles.
            if buf.is_empty() && !sess.has_pending(sid) {
                return Outcome::Park;
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
/// Connect head: raw TCP passthrough over `connect()` (PORTING §6.10).
pub mod connect_head {
    use super::codec;
    use super::consts::*;
    use super::errors;
    use super::pool::{Job, Token};
    use super::session::{Session, State};
    use super::socks5;
    use super::util::{now_ms, race, sleep_ms, yield_now};
    use ::worker::{SecureTransport, Socket};
    use futures_util::future::Either;
    use std::cell::Cell;
    use std::rc::Rc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn cancelled(job: &Job) {
        while !job.cancel.get() {
            job.wake.notified().await;
        }
    }

    pub async fn run(sess: Rc<Session>) {
        while let Ok(job) = sess.pool.connect_rx.recv().await {
            if sess.dead.get() {
                break;
            }
            if !sess.admit(&job) {
                continue;
            }
            // The token wait counts toward the queue wait.
            let left = QUEUE_WAIT_MS.saturating_sub(now_ms().saturating_sub(job.queued_at));
            let token = match race(sess.pool.acquire(), race(cancelled(&job), sleep_ms(left))).await {
                Either::Left(Some(t)) => t,
                Either::Left(None) => break, // pool closed: session gone
                Either::Right(Either::Left(())) => continue,
                Either::Right(Either::Right(())) => {
                    sess.close_stream(job.sid, REASON_TIMEOUT);
                    continue;
                }
            };
            if !sess.limits.reserve() {
                sess.close_stream(job.sid, REASON_THROTTLED);
                continue;
            }
            sess.set_state(job.sid, State::Active);
            run_job(&sess, &job, token).await;
        }
    }

    enum End {
        Eof,
        Error,
        Idle,
        Cancelled,
    }

    async fn close_socket(sock: &mut Socket) {
        let _ = race(sock.close(), sleep_ms(1_000)).await;
    }

    enum Open {
        Ready(Socket),
        Failed(String),
        Cancelled,
        TimedOut,
    }

    /// `connect()` is lazy: wait for opened() under the timeout.
    async fn open(host: &str, port: u16, job: &Job) -> Open {
        let mut sock = match Socket::builder()
            .secure_transport(SecureTransport::Off) // the client's TLS runs end to end
            .allow_half_open(false)
            .connect(host.to_string(), port)
        {
            Ok(s) => s,
            Err(e) => return Open::Failed(e.to_string()),
        };
        let opened = race(sock.opened(), race(cancelled(job), sleep_ms(CONNECT_TIMEOUT_MS))).await;
        let out = match opened {
            Either::Left(Ok(_)) => return Open::Ready(sock),
            Either::Left(Err(e)) => Open::Failed(e.to_string()),
            Either::Right(Either::Left(())) => Open::Cancelled,
            Either::Right(Either::Right(())) => Open::TimedOut,
        };
        close_socket(&mut sock).await;
        out
    }

    /// Opens a tunnel to the job's target through the SOCKS5 proxy. On failure the stream is
    /// already closed (or was cancelled) and `None` is returned.
    async fn open_via_socks5(sess: &Session, job: &Job, proxy: &Socks5) -> Option<Socket> {
        let sid = job.sid;
        let started = now_ms();
        let mut sock = match open(&proxy.host, proxy.port, job).await {
            Open::Ready(s) => s,
            Open::Cancelled => return None,
            Open::TimedOut => {
                ::worker::console_warn!("[wisp] socks5: proxy did not answer within the connect timeout");
                sess.close_stream(sid, REASON_TIMEOUT);
                return None;
            }
            Open::Failed(msg) => {
                if errors::is_subrequest_limit(&msg) {
                    fail(sess, sid, &msg);
                } else {
                    ::worker::console_warn!("[wisp] socks5: cannot reach the proxy: {}", msg);
                    sess.close_stream(sid, REASON_NETWORK_ERROR);
                }
                return None;
            }
        };
        let left = CONNECT_TIMEOUT_MS.saturating_sub(now_ms().saturating_sub(started));
        let hs = race(
            socks5::handshake(&mut sock, proxy, &job.host, job.port),
            race(cancelled(job), sleep_ms(left)),
        )
        .await;
        match hs {
            Either::Left(Ok(())) => return Some(sock),
            Either::Left(Err(e)) => {
                if let socks5::Error::Proxy(why) = e {
                    ::worker::console_warn!("[wisp] socks5: {}", why);
                }
                sess.close_stream(sid, e.reason());
            }
            Either::Right(Either::Left(())) => {}
            Either::Right(Either::Right(())) => sess.close_stream(sid, REASON_TIMEOUT),
        }
        close_socket(&mut sock).await;
        None
    }

    /// `_token` is held for the socket's whole lifetime and released on every return path.
    async fn run_job(sess: &Session, job: &Job, _token: Token) {
        let sid = job.sid;
        let proxy = sess.cfg.socks5.as_ref();
        let known = proxy.is_some()
            && (sess.cfg.socks5_always || sess.proxied_hosts.borrow().contains(&job.host));

        let mut sock = if let (true, Some(proxy)) = (known, proxy) {
            // The subrequest reserved by `run` pays for the proxy connection.
            match open_via_socks5(sess, job, proxy).await {
                Some(s) => s,
                None => return,
            }
        } else {
            match open(&job.host, job.port, job).await {
                Open::Ready(s) => s,
                Open::Cancelled => return,
                Open::TimedOut => {
                    sess.close_stream(sid, REASON_TIMEOUT);
                    return;
                }
                Open::Failed(msg) => {
                    let Some(proxy) = proxy.filter(|_| errors::is_cloudflare_refusal(&msg)) else {
                        fail(sess, sid, &msg);
                        return;
                    };
                    // Refused by Cloudflare: retry through the proxy (one more subrequest).
                    if !sess.limits.reserve() {
                        sess.close_stream(sid, REASON_THROTTLED);
                        return;
                    }
                    let sock = match open_via_socks5(sess, job, proxy).await {
                        Some(s) => s,
                        None => return,
                    };
                    sess.proxied_hosts.borrow_mut().insert(job.host.clone());
                    sock
                }
            }
        };

        if !job.replay.is_empty() && sock.write_all(&job.replay).await.is_err() {
            sess.close_stream(sid, REASON_NETWORK_ERROR);
            close_socket(&mut sock).await;
            return;
        }

        let (mut rd, mut wr) = tokio::io::split(sock);
        let last = Cell::new(now_ms());
        let end = {
            let c2u = async {
                loop {
                    let Some(p) = sess.next_packet(job).await else {
                        return End::Cancelled;
                    };
                    if wr.write_all(&p).await.is_err() {
                        return End::Error;
                    }
                    sess.ack(sid, p.len());
                    last.set(now_ms());
                }
            };
            let u2c = async {
                let mut pkt = vec![0u8; codec::HEADER_LEN + MAX_DATA_PAYLOAD];
                codec::write_header(&mut pkt, PKT_DATA, sid);
                loop {
                    match rd.read(&mut pkt[codec::HEADER_LEN..]).await {
                        Ok(0) => return End::Eof,
                        Ok(n) => {
                            if !sess.send_stream_packet(sid, &pkt[..codec::HEADER_LEN + n]) {
                                return End::Cancelled;
                            }
                            last.set(now_ms());
                            yield_now().await;
                        }
                        Err(_) => return End::Error,
                    }
                }
            };
            let idle = async {
                loop {
                    let quiet = now_ms().saturating_sub(last.get());
                    if quiet >= STREAM_IDLE_MS {
                        return End::Idle;
                    }
                    // Under pressure (raw jobs waiting for a head) a silent stream yields early.
                    if quiet >= PRESSURE_IDLE_MS && !sess.pool.connect_rx.is_empty() {
                        return End::Idle;
                    }
                    sleep_ms((STREAM_IDLE_MS - quiet).min(1_000)).await;
                }
            };
            match race(c2u, race(u2c, idle)).await {
                Either::Left(e) | Either::Right(Either::Left(e)) | Either::Right(Either::Right(e)) => e,
            }
        };
        match end {
            End::Eof => sess.close_stream(sid, REASON_VOLUNTARY),
            End::Error => sess.close_stream(sid, REASON_NETWORK_ERROR),
            End::Idle => sess.close_stream(sid, REASON_DATA_TIMEOUT),
            End::Cancelled => {} // inbound CLOSE or session gone: close silently
        }
        let mut sock = rd.unsplit(wr);
        close_socket(&mut sock).await;
    }

    fn fail(sess: &Session, sid: u32, msg: &str) {
        if errors::is_subrequest_limit(msg) {
            sess.limits.start_drain("subrequest budget exhausted");
        }
        sess.close_stream(sid, errors::map(msg));
    }
}

// ---------------------------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::codec::*;
    use super::consts::*;
    use super::errors;
    use super::fetch_head::http_in::{self, Chunked, ChunkErr, Framing, Head, Plan};
    use super::limits::Limits;
    use super::session::{continue_due, policy};
    use super::sniff::{classify, Verdict};

    #[test]
    fn handshake_continue_bytes() {
        assert_eq!(continue_packet(0, 128), vec![0x03, 0, 0, 0, 0, 0x80, 0, 0, 0]);
    }

    #[test]
    fn packet_layout_little_endian() {
        assert_eq!(close_packet(0x0102_0304, 0x48), vec![0x04, 4, 3, 2, 1, 0x48]);
        assert_eq!(data_packet(7, b"hi"), vec![0x02, 7, 0, 0, 0, b'h', b'i']);
        let f = decode(&[0x01, 9, 0, 0, 0, 1, 0x50, 0x00, b'a']).unwrap();
        assert_eq!((f.kind, f.sid), (0x01, 9));
        let c = decode_connect(f.payload).unwrap();
        assert_eq!((c.stream_type, c.port, c.host), (1, 80, &b"a"[..]));
        assert!(decode(&[1, 2, 3, 4]).is_none());
        assert!(decode_connect(&[1, 80, 0]).is_none());
        assert_eq!(chunk_packet(1, b"abc"), [&[2u8, 1, 0, 0, 0][..], b"3\r\nabc\r\n"].concat());
    }

    #[test]
    fn sniffing() {
        assert_eq!(classify(b"GET / HTTP/1.1"), Verdict::Http);
        assert_eq!(classify(b"OPTIONS "), Verdict::Http);
        assert_eq!(classify(b"PO"), Verdict::NeedMore);
        assert_eq!(classify(b"CONNECT x:443"), Verdict::Raw);
        assert_eq!(classify(b"CONN"), Verdict::NeedMore);
        assert_eq!(classify(&[0x16, 0x03, 0x01, 0x02, 0x00]), Verdict::Raw);
        // A TLS ClientHello full of 0x0a bytes must never be treated as HTTP.
        assert_eq!(classify(&[0x16, 0x03, 0x01, b'\n', b'\n', 0x0a]), Verdict::Raw);
        assert_eq!(classify(b"SSH-2.0-"), Verdict::Raw);
        assert_eq!(classify(b"get / "), Verdict::Raw);
    }

    #[test]
    fn continue_never_overstates() {
        let buf = 128;
        let mut credit = buf; // initial window from the stream-0 CONTINUE
        let mut queued = 0u32;
        // client sends its whole window
        for _ in 0..128 {
            credit -= 1;
            queued += 1;
        }
        assert!(queued + credit <= buf);
        // drain 63: not yet half
        for _ in 0..63 {
            queued -= 1;
            assert_eq!(continue_due(buf, queued, &mut credit), None);
        }
        queued -= 1; // 64 freed
        assert_eq!(continue_due(buf, queued, &mut credit), Some(64));
        assert_eq!(queued + credit, buf);
        // with packets still in flight (credit > 0) the advertisement shrinks accordingly
        let mut credit = 40;
        assert_eq!(continue_due(buf, 0, &mut credit), Some(88));
        assert_eq!(credit, 128);
    }

    #[test]
    fn subrequest_drain() {
        let l = Limits::new(47, 1_000_000);
        for _ in 0..46 {
            assert!(l.reserve());
            assert!(!l.draining());
        }
        assert!(l.reserve()); // the 47th still runs
        assert!(l.draining());
        assert!(!l.reserve());
        assert_eq!(l.used(), 47);
    }

    #[test]
    fn cpu_drain() {
        let l = Limits::new(47, 100);
        l.charge(99);
        assert!(!l.draining());
        l.charge(1);
        assert!(l.draining());
    }

    #[test]
    fn policy_checks() {
        assert_eq!(policy::check("localhost", 80), Err(REASON_BLOCKED));
        assert_eq!(policy::check("a.b.localhost", 80), Err(REASON_BLOCKED));
        assert_eq!(policy::check("metadata.google.internal", 80), Err(REASON_BLOCKED));
        assert_eq!(policy::check("10.0.0.1", 80), Err(REASON_BLOCKED));
        assert_eq!(policy::check("100.64.1.1", 80), Err(REASON_BLOCKED));
        assert_eq!(policy::check("169.254.169.254", 80), Err(REASON_BLOCKED));
        assert_eq!(policy::check("::1", 80), Err(REASON_BLOCKED));
        assert_eq!(policy::check("::ffff:192.168.1.1", 80), Err(REASON_BLOCKED));
        assert_eq!(policy::check("fe80::1", 80), Err(REASON_BLOCKED));
        assert_eq!(policy::check("fd00::1", 80), Err(REASON_BLOCKED));
        assert_eq!(policy::check("example.com", 25), Err(REASON_BLOCKED));
        assert_eq!(policy::check("example.com", 443), Ok(()));
        assert_eq!(policy::check("8.8.8.8", 53), Ok(()));
        assert_eq!(policy::check("2606:4700::1111", 443), Ok(()));
        assert_eq!(policy::check("::ffff:8.8.8.8", 443), Ok(()));
        assert_eq!(policy::check("1::2::3", 80), Err(REASON_INVALID));
        assert_eq!(policy::normalize("[::1]"), "::1");
        assert_eq!(policy::normalize("Example.COM."), "example.com");
        assert!(!policy::host_shape_ok("a b"));
        assert!(!policy::host_shape_ok(""));
        assert!(!policy::host_shape_ok(&"a".repeat(254)));
        assert!(policy::host_shape_ok("example.com"));
    }

    #[test]
    fn error_mapping() {
        assert_eq!(errors::map("connect ECONNREFUSED: connection refused"), REASON_REFUSED);
        assert_eq!(errors::map("Connection timed out"), REASON_TIMEOUT);
        assert_eq!(errors::map("DNS lookup failed: could not resolve host"), REASON_UNREACHABLE);
        assert_eq!(
            errors::map("proxy request failed, cannot connect to the specified address"),
            REASON_BLOCKED
        );
        assert_eq!(errors::map("TCP Loop detected"), REASON_BLOCKED);
        assert_eq!(errors::map("Too many subrequests."), REASON_THROTTLED);
        assert_eq!(errors::map("Network connection lost."), REASON_NETWORK_ERROR);
    }

    fn parsed(raw: &[u8]) -> http_in::Parsed {
        match http_in::parse_head(raw) {
            Head::Complete(p) => p,
            _ => panic!("expected complete head"),
        }
    }

    #[test]
    fn http_planning() {
        let p = parsed(b"GET /a?b HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(matches!(http_in::plan(&p), Plan::Fetch { framing: Framing::None, close: false, .. }));
        let p = parsed(b"GET / HTTP/1.0\r\n\r\n");
        assert!(matches!(http_in::plan(&p), Plan::Fetch { close: true, .. }));
        let p = parsed(b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello");
        assert!(matches!(http_in::plan(&p), Plan::Fetch { framing: Framing::Length(5), .. }));
        let p = parsed(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n");
        assert!(matches!(
            http_in::plan(&p),
            Plan::Fetch { framing: Framing::Chunked, expect_continue: true, .. }
        ));
        let p = parsed(b"GET /ws HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n");
        assert!(matches!(http_in::plan(&p), Plan::Unsupported));
        let p = parsed(b"POST / HTTP/1.1\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n");
        assert!(matches!(http_in::plan(&p), Plan::Unsupported));
        let p = parsed(b"POST / HTTP/1.1\r\nContent-Length: 2000000\r\n\r\n");
        assert!(matches!(http_in::plan(&p), Plan::TooLarge));
        let p = parsed(b"PROPFIND / HTTP/1.1\r\n\r\n");
        assert!(matches!(http_in::plan(&p), Plan::Unsupported));
        assert!(matches!(http_in::parse_head(b"GET / HTTP/1.1\r\nHost"), Head::Partial));
        assert!(matches!(http_in::parse_head(&[0x16, 3, 1, 0, 0, b'\r', b'\n', b'\r', b'\n']), Head::Bad));
    }

    #[test]
    fn urls() {
        assert_eq!(http_in::build_url("example.com", 80, "/x?y"), "http://example.com/x?y");
        assert_eq!(http_in::build_url("example.com", 443, "/"), "https://example.com/");
        assert_eq!(http_in::build_url("2001:db8::1", 80, "/"), "http://[2001:db8::1]/");
        assert_eq!(http_in::request_path("/a").as_deref(), Some("/a"));
        assert_eq!(http_in::request_path("http://evil.com/a?b").as_deref(), Some("/a?b"));
        assert_eq!(http_in::request_path("http://evil.com").as_deref(), Some("/"));
        assert_eq!(http_in::request_path("*").as_deref(), Some("/"));
        assert_eq!(http_in::request_path("evil.com:80"), None);
    }

    #[test]
    fn chunked_decoding() {
        let body = b"4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\nX-T: 1\r\n\r\nNEXT";
        // feed byte by byte to exercise resumption
        let mut d = Chunked::default();
        let mut done = None;
        for i in 1..=body.len() {
            if let Some(n) = d.feed(&body[..i], 1024).unwrap() {
                done = Some(n);
                break;
            }
        }
        assert_eq!(d.out, b"Wikipedia");
        assert_eq!(&body[done.unwrap()..], b"NEXT");
        let mut d = Chunked::default();
        assert_eq!(d.feed(b"zz\r\n", 1024), Err(ChunkErr::Bad));
        let mut d = Chunked::default();
        assert_eq!(d.feed(b"800\r\n", 1024), Err(ChunkErr::TooLarge));
    }

    #[test]
    fn config_clamps() {
        let c = super::Config::from_vars(|k| match k {
            "FETCH_HEADS" => Some("9".into()),
            "CONNECT_HEADS" => Some("7".into()),
            "SUBREQUEST_SOFT_LIMIT" => Some("80".into()),
            "PATH_PREFIX" => Some("secret".into()),
            _ => None,
        });
        assert_eq!((c.fetch_heads, c.connect_heads, c.subrequest_soft), (4, 3, 49));
        assert_eq!(c.path_prefix, "/secret/");
        let d = super::Config::default();
        assert_eq!((d.fetch_heads, d.connect_heads, d.buffer_packets, d.subrequest_soft), (4, 2, 128, 47));
        assert_eq!(d.path_prefix, "/");
    }

    #[test]
    fn socks5_config() {
        let vars = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string())
        };
        // Not configured.
        assert_eq!(super::Config::default().socks5, None);
        assert!(!super::Config::default().socks5_always);
        // Full URL, credentials percent-decoded.
        let c = super::Config::from_vars(vars(&[(
            "SOCKS5_URL",
            "socks5h://user-my_username:p%40ss@dc.example.net:8000",
        )]));
        let p = c.socks5.unwrap();
        assert_eq!((p.host.as_str(), p.port), ("dc.example.net", 8000));
        assert_eq!(p.username.as_deref(), Some("user-my_username"));
        assert_eq!(p.password.as_deref(), Some("p@ss"));
        assert!(!format!("{:?}", p).contains("p@ss"), "Debug must not print the password");
        // Separate variables override the URL's parts; dashed names work too.
        let c = super::Config::from_vars(vars(&[
            ("SOCKS5-URL", "socks5://old:old@proxy.example.net:1111"),
            ("SOCKS5-PORT", "9050"),
            ("SOCKS5_USERNAME", "u"),
            ("SOCKS5_PASSWORD", "secret"),
            ("SOCKS5_MODE", "Always"),
        ]));
        assert!(c.socks5_always);
        let p = c.socks5.unwrap();
        assert_eq!((p.host.as_str(), p.port), ("proxy.example.net", 9050));
        assert_eq!((p.username.as_deref(), p.password.as_deref()), (Some("u"), Some("secret")));
        // Bare host gets the default port; IPv6 literal in brackets.
        let p = super::Config::from_vars(vars(&[("SOCKS5_URL", "proxy.example.net")])).socks5.unwrap();
        assert_eq!((p.port, p.username), (SOCKS5_DEFAULT_PORT, None));
        let p = super::Config::from_vars(vars(&[("SOCKS5_URL", "socks5://[2001:db8::1]:1081")])).socks5.unwrap();
        assert_eq!((p.host.as_str(), p.port), ("2001:db8::1", 1081));
        // Unusable values disable the proxy instead of failing requests.
        for bad in ["http://proxy.example.net:8080", "proxy.example.net:0", "proxy.example.net:99999", "   "] {
            let pairs: &'static [(&'static str, &'static str)] =
                Box::leak(vec![("SOCKS5_URL", bad)].into_boxed_slice());
            assert_eq!(super::Config::from_vars(vars(pairs)).socks5, None, "{bad}");
        }
    }

    #[test]
    fn socks5_requests() {
        use super::socks5::*;
        assert_eq!(greeting(false), vec![5, 1, 0]);
        assert_eq!(greeting(true), vec![5, 2, 0, 2]);
        assert_eq!(auth_request("ab", "xyz").unwrap(), vec![1, 2, b'a', b'b', 3, b'x', b'y', b'z']);
        assert!(auth_request("", "x").is_none());
        assert!(auth_request(&"a".repeat(256), "x").is_none());
        let mut want = vec![5, 1, 0, 3, 11];
        want.extend_from_slice(b"example.com");
        want.extend_from_slice(&[0x01, 0xbb]);
        assert_eq!(connect_request("example.com", 443).unwrap(), want);
        assert_eq!(connect_request("1.2.3.4", 80).unwrap(), vec![5, 1, 0, 1, 1, 2, 3, 4, 0, 80]);
        let v6 = connect_request("2001:db8::1", 443).unwrap();
        assert_eq!((v6[3], v6.len(), v6[4], v6[5], v6[19]), (4, 22, 0x20, 0x01, 1));
        assert_eq!(reply_reason(0x02), REASON_BLOCKED);
        assert_eq!(reply_reason(0x04), REASON_UNREACHABLE);
        assert_eq!(reply_reason(0x05), REASON_REFUSED);
        assert_eq!(reply_reason(0x01), REASON_NETWORK_ERROR);
    }

    /// In-memory stand-in for the proxy socket: reads come from a script, writes are recorded.
    struct FakeProxy {
        script: Vec<u8>,
        pos: usize,
        written: Vec<u8>,
    }

    impl tokio::io::AsyncRead for FakeProxy {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let n = buf.remaining().min(self.script.len() - self.pos);
            let start = self.pos;
            buf.put_slice(&self.script[start..start + n]);
            self.pos += n;
            std::task::Poll::Ready(Ok(())) // n == 0 is EOF
        }
    }

    impl tokio::io::AsyncWrite for FakeProxy {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.written.extend_from_slice(buf);
            std::task::Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// The fake never returns Pending, so one poll finishes the handshake.
    fn run_handshake(script: &[u8], user: Option<&str>, host: &str) -> (Result<(), super::socks5::Error>, Vec<u8>) {
        use std::future::Future;
        let proxy = Socks5 {
            host: "proxy".into(),
            port: 1080,
            username: user.map(str::to_string),
            password: user.map(|_| "pw".to_string()),
        };
        let mut fake = FakeProxy { script: script.to_vec(), pos: 0, written: Vec::new() };
        let r = {
            let mut fut = std::pin::pin!(super::socks5::handshake(&mut fake, &proxy, host, 443));
            let mut cx = std::task::Context::from_waker(futures_util::task::noop_waker_ref());
            let std::task::Poll::Ready(r) = fut.as_mut().poll(&mut cx) else { panic!("handshake pended") };
            r
        };
        assert_eq!(fake.pos, fake.script.len(), "handshake must consume exactly the reply");
        (r, fake.written)
    }

    #[test]
    fn socks5_handshake() {
        use super::socks5::Error;
        // No auth, IPv4 bound address.
        let (r, w) = run_handshake(&[5, 0, 5, 0, 0, 1, 9, 9, 9, 9, 0, 1], None, "example.com");
        assert_eq!(r, Ok(()));
        let mut want = vec![5, 1, 0, 5, 1, 0, 3, 11];
        want.extend_from_slice(b"example.com");
        want.extend_from_slice(&[0x01, 0xbb]);
        assert_eq!(w, want);
        // Username/password, domain-name bound address.
        let (r, w) = run_handshake(&[5, 2, 1, 0, 5, 0, 0, 3, 3, b'a', b'b', b'c', 0, 1], Some("me"), "1.2.3.4");
        assert_eq!(r, Ok(()));
        assert_eq!(w, vec![5, 2, 0, 2, 1, 2, b'm', b'e', 2, b'p', b'w', 5, 1, 0, 1, 1, 2, 3, 4, 0x01, 0xbb]);
        // Credentials rejected.
        let (r, _) = run_handshake(&[5, 2, 1, 1], Some("me"), "example.com");
        assert!(matches!(r, Err(Error::Proxy(_))));
        // Proxy wants auth that isn't configured / accepts nothing offered.
        assert!(matches!(run_handshake(&[5, 2], None, "example.com").0, Err(Error::Proxy(_))));
        assert!(matches!(run_handshake(&[5, 0xff], None, "example.com").0, Err(Error::Proxy(_))));
        // Target refused / unreachable through the proxy.
        assert_eq!(run_handshake(&[5, 0, 5, 5, 0, 1], None, "example.com").0, Err(Error::Target(REASON_REFUSED)));
        assert_eq!(run_handshake(&[5, 0, 5, 4, 0, 1], None, "example.com").0, Err(Error::Target(REASON_UNREACHABLE)));
        // Not SOCKS5 / truncated.
        assert!(matches!(run_handshake(b"HT", None, "example.com").0, Err(Error::Proxy(_))));
        assert!(matches!(run_handshake(&[5, 0, 5, 0], None, "example.com").0, Err(Error::Proxy(_))));
    }

    #[test]
    fn cloudflare_refusal_detection() {
        assert!(errors::is_cloudflare_refusal(
            "proxy request failed, cannot connect to the specified address"
        ));
        assert!(!errors::is_cloudflare_refusal("connect ECONNREFUSED: connection refused"));
        assert!(!errors::is_cloudflare_refusal("Too many subrequests."));
        assert!(!errors::is_cloudflare_refusal("Network connection lost."));
    }
}
