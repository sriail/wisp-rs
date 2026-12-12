// Cross-platform launcher (works from PowerShell, cmd and sh).
//   node run.mjs dev            start `wrangler dev --local-protocol https` (DEBUG_STATS on)
//   node run.mjs dev-socks5     same, with SOCKS5_URL pointing at test/socks5-proxy.mjs
//   node run.mjs local [args]   run both suites against wss://localhost:8787/
//   node run.mjs socks5 [args]  run the SOCKS5 fallback suite against a `dev-socks5` Worker
//   node run.mjs prod  [args]   run both suites against $WISP_URL (TLS verification on)
import { spawnSync, spawn } from "node:child_process";
import { homedir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { PROXY_URL } from "./socks5-proxy.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const [mode = "local", ...args] = process.argv.slice(2);
const sep = process.platform === "win32" ? ";" : ":";

if (mode === "dev" || mode === "dev-socks5") {
  const socks = mode === "dev-socks5" ? ["--var", `SOCKS5_URL:${PROXY_URL}`] : [];
  const wrangler = path.join(here, "node_modules", ".bin", process.platform === "win32" ? "wrangler.cmd" : "wrangler");
  const env = { ...process.env, PATH: [path.join(homedir(), ".cargo", "bin"), process.env.PATH].join(sep) };
  const child = spawn(wrangler, ["dev", "--local-protocol", "https", "--port", "8787", "--var", "DEBUG_STATS:1",
    // Local workerd has no CPU limit; lift the heuristic so large-transfer tests measure flow
    // control instead of the Free-plan drain (which is tested in production).
    "--var", "CPU_UNITS_SOFT:100000000", ...socks, ...args], {
    cwd: root,
    env,
    stdio: "inherit",
    shell: process.platform === "win32",
  });
  child.on("exit", (c) => process.exit(c ?? 0));
} else {
  const env = { ...process.env };
  let suites = ["wisp-raw.mjs", "epoxy-e2e.mjs"];
  if (mode === "local" || mode === "socks5") {
    if (mode === "socks5") suites = ["socks5-e2e.mjs"];
    env.WISP_URL ||= "wss://localhost:8787/";
    env.WISP_MODE = "local";
    env.NODE_TLS_REJECT_UNAUTHORIZED = "0"; // wrangler's self-signed local certificate only
  } else if (mode === "prod") {
    if (!env.WISP_URL) {
      console.error("Set WISP_URL, e.g. wss://wisp-rs.<subdomain>.workers.dev/");
      process.exit(2);
    }
    env.WISP_MODE = "prod";
  } else {
    console.error(`unknown mode ${mode}`);
    process.exit(2);
  }
  let failed = 0;
  for (const suite of suites) {
    const r = spawnSync(process.execPath, ["--no-warnings", path.join(here, suite), ...args], { env, stdio: "inherit" });
    if (r.status !== 0) failed++;
    console.log("");
  }
  process.exit(failed ? 1 : 0);
}
