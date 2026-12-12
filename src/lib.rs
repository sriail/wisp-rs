//! Entry points, request guards and the WebSocket upgrade. No protocol logic lives here.
//!
//! The local module is named `worker`, like the `worker` crate, so the crate is always
//! referred to as `::worker` (PORTING.md §2).

mod worker;

use ::worker::{event, Context, Env, Request, Response, Result, WebSocketPair};

#[event(start)]
fn start() {
    console_error_panic_hook::set_once();
}

/// Short plain-text response; never leaks internals.
fn plain(status: u16, msg: &str, upgrade: bool) -> Result<Response> {
    let mut resp = Response::ok(msg)?.with_status(status);
    let h = resp.headers_mut();
    h.set("content-type", "text/plain; charset=utf-8")?;
    if upgrade {
        h.set("upgrade", "websocket")?;
        h.set("connection", "Upgrade")?;
    }
    Ok(resp)
}

#[event(fetch)]
async fn fetch(req: Request, env: Env, _ctx: Context) -> Result<Response> {
    let cfg = worker::Config::from_vars(|name| {
        env.var(name)
            .or_else(|_| env.secret(name))
            .ok()
            .map(|v| v.to_string())
    });

    // A variable that is set but unusable (e.g. a malformed SOCKS5_URL) refuses service instead
    // of silently running without it. The reason is logged; the value never is.
    if let Some(why) = cfg.config_error {
        ::worker::console_error!("[wisp] configuration error: {}", why);
        return plain(500, "Proxy misconfigured.\n", false);
    }

    let url = req.url()?;
    // wss:// only. Cloudflare terminates TLS; plain http is never upgraded.
    if url.scheme() != "https" {
        return plain(426, "Use wss:// (https) to connect.\n", false);
    }
    // Wisp URL rule: the path ends with "/" (wsproxy-style /prefix/host:port paths are not served).
    let path = url.path();
    if !path.starts_with(cfg.path_prefix.as_str()) || !path.ends_with('/') {
        return plain(404, "Not Found\n", false);
    }
    let wants_ws = req
        .headers()
        .get("upgrade")?
        .map(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("websocket")))
        .unwrap_or(false);
    if !wants_ws {
        return plain(426, "Wisp endpoint: WebSocket upgrade required.\n", true);
    }

    // No Sec-WebSocket-Protocol is echoed, even if the client offers subprotocols.
    let pair = WebSocketPair::new()?;
    // Compatibility dates >= 2026-03-17 (`websocket_standard_binary_type`) default binaryType to
    // "blob"; Wisp packets must arrive as ArrayBuffers. Set it before accept(), as documented.
    pair.server
        .as_ref()
        .set_binary_type(::worker::web_sys::BinaryType::Arraybuffer);
    pair.server.accept()?;
    wasm_bindgen_futures::spawn_local(worker::run_session(pair.server, cfg));
    Response::from_websocket(pair.client)
}
