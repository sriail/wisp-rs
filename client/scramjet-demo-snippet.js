// EXPERIMENTAL: try the /fetch fallback on the public scramjet demo (https://scramjet.mercurywork.shop/)
// without rebuilding it. The demo only offers stock Libcurl/Epoxy transports, so this wraps the
// demo's own Epoxy transport with client/hybrid-transport.mjs when you apply settings.
//
// 1. Open the demo, open DevTools → Console, paste this whole file and press Enter.
// 2. Settings → Wisp server: a wisp-rs Worker that has the /fetch endpoint (this branch), e.g.
//    wss://claude-fetch-fallback-experiment-wisp-rs.<subdomain>.workers.dev/ → Transport: Epoxy →
//    Apply Settings. The console logs "[hybrid] active".
// 3. Browse. `__hybrid.stats` shows how many requests used Wisp, /fetch and fallbacks.
//
// Reloading the demo removes the hook; paste again after a reload. epoxy-transport still logs a
// red "tls handshake eof" console error for each request that then succeeds via /fetch.
(async () => {
  const MODULE =
    "https://raw.githubusercontent.com/sriail/wisp-rs/claude/fetch-fallback-experiment/client/hybrid-transport.mjs";
  const src = await (await fetch(MODULE, { cache: "no-store" })).text();
  const { default: HybridTransport } = await import(URL.createObjectURL(new Blob([src], { type: "text/javascript" })));
  const C = window.$scramjetController?.Controller;
  if (!C) throw new Error("not the scramjet demo (no $scramjetController)");
  C.prototype.__origSetTransport ??= C.prototype.setTransport;
  C.prototype.setTransport = function (inner) {
    // epoxy-transport keeps its Wisp URL in `wisp`; the /fetch URL is derived from it.
    const wisp = inner?.wisp ?? inner?.opts?.wisp;
    if (!wisp || inner?.constructor?.name === "HybridTransport") return C.prototype.__origSetTransport.call(this, inner);
    const hybrid = new HybridTransport({ wisp, inner });
    window.__hybrid = hybrid;
    console.log("[hybrid] active for", wisp, "→ fallback", hybrid.fetchUrl);
    return C.prototype.__origSetTransport.call(this, hybrid);
  };
  console.log("[hybrid] armed: Settings → Wisp server + Epoxy → Apply Settings");
})();
