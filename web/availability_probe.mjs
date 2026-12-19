// Probe Seattle-local executors and write availability.json for the
// ChatGPT category menu (chatgpt_categories.mjs). Only tools that run on
// Seattle itself are listed; target_pc tools depend on the chosen PC, so
// they are never marked unavailable here. Re-run after installing an
// executor or service:  sudo node availability_probe.mjs
// (sudo so it can read the joons-search process environment key names;
// values are never printed or stored.)
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));

// tool -> how to tell its executor exists on this machine.
// env: any of these keys set in the joons-search process environment.
// programs: any of these on PATH. port: localhost TCP port listening.
const CATALOG = {
  "archive.archivebox": { env: ["ARCHIVEBOX_BIN"], programs: ["archivebox"], port: 5797 },
  "cn.wechat": { env: ["WECHAT_API_URL"] },
  "developer.deny": { programs: ["cargo-deny"] },
  "developer.forecall": { programs: ["forecall"] },
  "developer.generate": { programs: ["cargo-generate"] },
  "developer.nextest": { programs: ["cargo-nextest"] },
  "developer.prek": { programs: ["prek"] },
  "developer.promptfoo": { programs: ["promptfoo"] },
  "developer.serena": { programs: ["serena"] },
  "download.aria2": { env: ["ARIA2_RPC_URL"], port: 6800 },
  "download.gallery_dl": { programs: ["gallery-dl"] },
  "feed.rsshub": { env: ["RSSHUB_URL"] },
  "fetch.crawl4ai": { env: ["CRAWL4AI_URL"] },
  "fetch.firecrawl": { env: ["FIRECRAWL_URL"] },
  "fetch.jina": { env: ["JINA_READER_URL"] },
  "fetch.scrapling": { programs: ["scrapling"] },
  "fetch.trafilatura": { env: ["TRAFILATURA_BIN"], programs: ["trafilatura"] },
  "media.ytdlp": { programs: ["yt-dlp"] },
  "search.one_search": { env: ["ONE_SEARCH_BIN"], programs: ["one-search-mcp"] },
  "search.openserp": { env: ["OPENSERP_URL"] },
  "search.searxng_cn": { env: ["SEARXNG_CN_URL"] },
  "search.searxng_global": { env: ["SEARXNG_GLOBAL_SEATTLE_URL", "SEARXNG_GLOBAL_FRANKFURT_URL", "SEARXNG_GLOBAL_URL"] },
  "watch.changedetection": { env: ["CHANGEDETECTION_URL"], port: 5000 },
};

const searchEnvKeys = () => {
  try {
    const pid = execFileSync("pgrep", ["-f", "modules/search/joons-search"], { encoding: "utf8" })
      .trim().split("\n")[0];
    const raw = fs.readFileSync(`/proc/${pid}/environ`, "utf8");
    return new Set(raw.split("\0").map(kv => kv.split("=")[0]).filter(Boolean));
  } catch { return new Set(); }
};

const onPath = program => (process.env.PATH || "").split(":").some(dir => {
  try { fs.accessSync(path.join(dir, program), fs.constants.X_OK); return true; }
  catch { return false; }
});

const portOpen = port => new Promise(resolve => {
  const socket = net.connect({ host: "127.0.0.1", port });
  const done = ok => { socket.destroy(); resolve(ok); };
  socket.setTimeout(400, () => done(false));
  socket.once("connect", () => done(true));
  socket.once("error", () => done(false));
});

const envKeys = searchEnvKeys();
const availability = {};
for (const [tool, probe] of Object.entries(CATALOG)) {
  const checks = [];
  if (probe.env) checks.push(probe.env.some(k => envKeys.has(k)));
  if (probe.programs) checks.push(probe.programs.some(onPath));
  if (probe.port) checks.push(await portOpen(probe.port));
  if (!checks.some(Boolean)) {
    const missing = [
      ...(probe.programs || []),
      ...(probe.env || []).map(k => `${k} unset`),
      ...(probe.port ? [`port ${probe.port} closed`] : []),
    ].join(", ");
    availability[tool] = { available: false, reason: `executor not installed/configured on Seattle (${missing})` };
  }
}

const out = path.join(here, "availability.json");
fs.writeFileSync(out, JSON.stringify(availability, null, 2) + "\n");
console.log(`wrote ${out}: ${Object.keys(availability).length} unavailable`);
for (const tool of Object.keys(availability)) console.log(" unavailable", tool);
