// Seattle-local executor inventory for chatgpt_categories.mjs.
// Run as the service account. See docs/availability.md before publishing.
// No executor, search query or external service request runs in this probe.
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { createHash, randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(import.meta.url);

// This table describes Seattle executors only. A local check cannot
// determine whether the same tool runs successfully on a remote PC.
const CATALOG = {
  "archive.archivebox": { binary: "ARCHIVEBOX_BIN", programs: ["archivebox"] },
  "cn.wechat": { env: ["WECHAT_API_URL"] },
  "developer.deny": { programs: ["cargo-deny"] },
  "developer.forecall": { programs: ["forecall"] },
  "developer.generate": { programs: ["cargo-generate"] },
  "developer.nextest": { programs: ["cargo-nextest"] },
  "developer.prek": { programs: ["prek"] },
  "developer.promptfoo": { programs: ["promptfoo"] },
  "developer.serena": { programs: ["serena"] },
  "download.aria2": { env: ["ARIA2_RPC_URL"], port: 6800 },
  "download.gallery_dl": { binary: "GALLERY_DL_BIN", programs: ["gallery-dl"] },
  "feed.rsshub": { env: ["RSSHUB_URL"] },
  "fetch.crawl4ai": { env: ["CRAWL4AI_URL"] },
  "fetch.firecrawl": { env: ["FIRECRAWL_URL"] },
  "fetch.jina": { env: ["JINA_READER_URL"] },
  "fetch.scrapling": { binary: "SCRAPLING_BIN", programs: ["scrapling"] },
  "fetch.trafilatura": { binary: "TRAFILATURA_BIN", programs: ["trafilatura"] },
  "media.ytdlp": { binary: "YTDLP_BIN", programs: ["yt-dlp"] },
  "search.one_search": { binary: "ONE_SEARCH_BIN", programs: ["one-search-mcp"] },
  "search.openserp": { env: ["OPENSERP_URL"] },
  "search.searxng_cn": { env: ["SEARXNG_CN_URL"] },
  "search.searxng_global": { env: ["SEARXNG_GLOBAL_SEATTLE_URL", "SEARXNG_GLOBAL_FRANKFURT_URL", "SEARXNG_GLOBAL_URL"] },
  "watch.changedetection": { env: ["CHANGEDETECTION_URL"], port: 5000 },
};

const flags = new Set(Object.values(CATALOG).flatMap(p => p.env ?? []));
const binaries = new Set(Object.values(CATALOG).map(p => p.binary).filter(Boolean));

// Match the running executable rather than the install path or a substring
// in a shell command. A second match makes the observation ambiguous.
function findService(procDir) {
  const candidates = [];
  for (const pid of fs.readdirSync(procDir)) {
    if (!/^\d+$/.test(pid)) continue;
    const dir = path.join(procDir, pid);
    let name;
    try { name = fs.readFileSync(path.join(dir, "comm"), "utf8").trim(); }
    catch (error) {
      if (error.code === "ENOENT" || error.code === "ESRCH") continue;
      throw error;
    }
    if (name !== "joons-search") continue;
    const exe = fs.readlinkSync(path.join(dir, "exe"));
    if (path.basename(exe) !== "joons-search") continue;
    const argv = fs.readFileSync(path.join(dir, "cmdline"), "utf8").split("\0");
    if (argv[1] !== "serve") continue;
    const { dev, ino } = fs.statSync(dir, { bigint: true });
    candidates.push({ dir, exe, dev, ino });
  }
  if (candidates.length !== 1) throw new Error("ambiguous search process");
  return candidates[0];
}

// Keep the identity check around both the environment read and the TCP
// checks. Never include a proc path, environment value or raw error in output.
function serviceSnapshot(procDir) {
  try {
    const service = findService(procDir);
    const raw = fs.readFileSync(path.join(service.dir, "environ"), "utf8");
    const env = new Map();
    for (const entry of raw.split("\0")) {
      const separator = entry.indexOf("=");
      if (separator <= 0) continue;
      const key = entry.slice(0, separator);
      if (key === "PATH" || binaries.has(key)) env.set(key, entry.slice(separator + 1));
      if (flags.has(key)) env.set(key, !!entry.slice(separator + 1).trim());
    }
    if (raw.length === 0) throw new Error("empty environment");
    return { service, env };
  } catch {
    throw new Error("Cannot identify and read one running search process");
  }
}

function isExecutable(file) {
  try {
    if (!fs.statSync(file).isFile()) return false;
    fs.accessSync(file, fs.constants.X_OK);
    return true;
  } catch { return false; }
}

function executable(name, searchPath) {
  if (!name || !name.trim()) return false;
  if (path.isAbsolute(name)) return isExecutable(name);
  if (name.includes("/")) return false;
  return (searchPath ?? "").split(path.delimiter).some(dir =>
    path.isAbsolute(dir) && isExecutable(path.join(dir, name)));
}

const portOpen = port => new Promise(resolve => {
  const socket = net.connect({ host: "127.0.0.1", port });
  const done = ok => { socket.destroy(); resolve(ok); };
  socket.setTimeout(400, () => done(false));
  socket.once("connect", () => done(true));
  socket.once("error", () => done(false));
});

async function available(probe, env, operatorPath, isOpen) {
  // Rust's env::var(...).unwrap_or_else(...) uses the default program only
  // when the override is absent. A bad explicit path must not fall through.
  if (probe.binary && env.has(probe.binary)) {
    return executable(env.get(probe.binary), env.get("PATH"));
  }
  if (probe.env?.some(k => env.get(k))) return true;
  const dirs = probe.binary ? env.get("PATH") : operatorPath;
  if (probe.programs?.some(name => executable(name, dirs))) return true;
  return probe.port ? isOpen(probe.port) : false;
}

function menuVersion(out) {
  const stat = fs.lstatSync(out, { throwIfNoEntry: false, bigint: true });
  if (!stat) return null;
  if (!stat.isFile()) throw new Error("Invalid menu file");
  const { dev, ino, ctimeNs, size, mode, uid, gid } = stat;
  return { dev, ino, ctimeNs, size, mode, uid, gid };
}

function publish(out, before, missing) {
  const temp = out + "." + randomUUID() + ".tmp";
  const fd = fs.openSync(temp, "wx", 0o600);
  try {
    fs.writeFileSync(fd, JSON.stringify(missing, null, 2) + "\n");
    if (before) fs.fchownSync(fd, Number(before.uid), Number(before.gid));
    fs.fchmodSync(fd, before ? Number(before.mode & 0o777n) : 0o644);
    fs.fsyncSync(fd);
    const current = menuVersion(out);
    if (!!before !== !!current || (before && Object.keys(before).some(k => before[k] !== current[k]))) {
      throw new Error("The menu changed while probing");
    }
    fs.renameSync(temp, out);
  } finally {
    fs.closeSync(fd);
    fs.rmSync(temp, { force: true });
  }
}

function pinnedMenu(out, expected, tool) {
  const bytes = fs.readFileSync(out);
  if (createHash("sha256").update(bytes).digest("hex") !== expected) {
    throw new Error("The menu no longer matches the reviewed version");
  }
  const prior = JSON.parse(bytes);
  if (!prior || typeof prior !== "object" || Array.isArray(prior)) throw new Error("Invalid menu");
  if (Object.hasOwn(prior, tool) && (prior[tool]?.available !== false ||
      typeof prior[tool].reason !== "string" ||
      !prior[tool].reason.startsWith("executor not installed/configured on Seattle ("))) {
    throw new Error("Refusing to overwrite a manual menu entry");
  }
  return prior;
}

export async function runProbe(args, {
  procDir = "/proc", out = path.join(path.dirname(script), "availability.json"),
  isOpen = portOpen, operatorPath = process.env.PATH,
} = {}) {
  const check = args[0] === "--check";
  const tool = args[1];
  const single = args[0] === "--refresh-one" && args.length === 4 &&
    Object.hasOwn(CATALOG, tool) && args[2] === "--expected-sha256" && /^[a-f0-9]{64}$/.test(args[3]);
  if (args.length && !single && !(check &&
      (args.length === 1 || (args.length === 2 && Object.hasOwn(CATALOG, tool))))) {
    throw new Error("Usage: node availability_probe.mjs [--check [tool] | --refresh-one tool --expected-sha256 digest]");
  }
  const before = check ? null : menuVersion(out);
  const prior = single ? pinnedMenu(out, args[3], tool) : null;
  const { service, env } = serviceSnapshot(procDir);
  const unavailable = {};
  for (const name of tool ? [tool] : Object.keys(CATALOG)) {
    const probe = CATALOG[name];
    if (await available(probe, env, operatorPath, isOpen)) continue;
    const missing = [
      ...(probe.programs || []),
      ...(probe.binary ? [probe.binary + " unset or unusable"] : []),
      ...(probe.env || []).map(k => k + " unset"),
      ...(probe.port ? ["port " + probe.port + " closed"] : []),
    ].join(", ");
    unavailable[name] = { available: false, reason: "executor not installed/configured on Seattle (" + missing + ")" };
  }
  const next = serviceSnapshot(procDir);
  if (Object.keys(service).some(k => service[k] !== next.service[k]) ||
      env.size !== next.env.size || [...env].some(([k, v]) => next.env.get(k) !== v)) {
    throw new Error("The search process changed while probing");
  }
  if (single) {
    if (Object.hasOwn(unavailable, tool)) prior[tool] = unavailable[tool];
    else delete prior[tool];
    publish(out, before, prior);
    return { tool, configured: !Object.hasOwn(unavailable, tool), published: true };
  }
  if (!check) publish(out, before, unavailable);
  if (tool) return { tool, configured: !Object.hasOwn(unavailable, tool) };
  return { published: !check, unavailable };
}

if (process.argv[1] && fs.realpathSync(process.argv[1]) === script) {
  try {
    const result = await runProbe(process.argv.slice(2));
    console.log(JSON.stringify(result));
  } catch {
    console.error("Cannot refresh executor inventory. Check arguments, search process and menu permissions.");
    process.exitCode = 1;
  }
}
