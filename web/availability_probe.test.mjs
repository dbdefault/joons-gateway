import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const linux = process.platform === "linux";
const script = fileURLToPath(new URL("availability_probe.mjs", import.meta.url));

function workspace(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "availability-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const out = path.join(root, "availability.json");
  fs.writeFileSync(out, '{"prior":true}\n', { mode: 0o640 });
  return { root, out };
}

test("an isolated CLI check cannot overwrite the last menu when discovery fails", { skip: !linux }, t => {
  const { root, out } = workspace(t);
  const copy = path.join(root, "availability_probe.mjs");
  fs.copyFileSync(script, copy);
  for (const args of [["--check", "search.one_search"], ["--check", "other"], ["--force"]]) {
    const result = spawnSync(process.execPath, [copy, ...args], {
      env: { PATH: root }, encoding: "utf8", timeout: 5000,
    });
    assert.equal(fs.readFileSync(out, "utf8"), '{"prior":true}\n', "a probe changed the menu");
    assert.ok(result.status === 0 || result.status === 1);
    if (args[1] !== "search.one_search") assert.equal(result.status, 1);
    assert.ok(!(result.stdout + result.stderr).includes(root));
  }
});

// A synthetic proc tree keeps the tests independent of the operator's daemon.
function fixture(t) {
  const { root, out } = workspace(t);
  const procDir = path.join(root, "proc");
  const bin = path.join(root, "bin");
  fs.mkdirSync(procDir);
  fs.mkdirSync(bin);
  function executable(name, mode = 0o755) {
    const p = path.join(bin, name);
    fs.writeFileSync(p, "synthetic file, never executed", { mode });
    return p;
  }
  function service({ pid = 91, exe = "/srv/release-slots/joons-search/hash/joons-search",
    args = ["serve"], env = { PATH: bin } } = {}) {
    const dir = path.join(procDir, String(pid));
    fs.mkdirSync(dir);
    fs.writeFileSync(path.join(dir, "comm"), "joons-search\n");
    fs.symlinkSync(exe, path.join(dir, "exe"));
    fs.writeFileSync(path.join(dir, "cmdline"), [exe, ...args, ""].join("\0"));
    fs.writeFileSync(path.join(dir, "environ"), Object.entries(env).map(([k, v]) => k + "=" + v + "\0").join(""));
    return dir;
  }
  const options = { procDir, out, isOpen: async () => false, operatorPath: "" };
  return { root, bin, service, executable, options };
}

test("both release slots and old module paths see the configured adapter", { skip: !linux }, async t => {
  const { runProbe } = await import("./availability_probe.mjs");
  for (const exe of [undefined, "/srv/modules/search/joons-search"]) {
    const f = fixture(t);
    f.service({ exe, env: {
      ONE_SEARCH_BIN: f.executable("adapter=valid"), S2_API_KEY: "do-not-print",
      OPENSERP_URL: "https://example.org/private-setting",
    } });
    f.service({ pid: 92, exe: "/tmp/other", args: ["serve"] });
    f.service({ pid: 93, args: ["version"] });
    const state = await runProbe(["--check", "search.one_search"], f.options);
    assert.deepEqual(state, { tool: "search.one_search", configured: true });
    const report = await runProbe(["--check"], f.options);
    assert.equal(report.unavailable["search.one_search"], undefined);
    assert.equal(report.unavailable["search.openserp"], undefined);
    assert.ok(!JSON.stringify(report).includes(f.root));
    assert.doesNotMatch(JSON.stringify(report), /do-not-print|private-setting|S2_API_KEY/);
    assert.equal(fs.readFileSync(f.options.out, "utf8"), '{"prior":true}\n');
  }
});

test("unknown, ambiguous, unreadable and changing instances preserve the menu", { skip: !linux }, async t => {
  const { runProbe } = await import("./availability_probe.mjs");
  for (const mode of ["none", "two", "unreadable", "replaced", "swapped", "lost"]) {
    const f = fixture(t);
    if (mode !== "none") {
      const dir = f.service();
      if (mode === "two") f.service({ pid: 92 });
      if (mode === "unreadable") fs.rmSync(path.join(dir, "environ"));
      if (["replaced", "swapped", "lost"].includes(mode)) {
        f.options.isOpen = async () => {
          if (fs.existsSync(dir) && !fs.existsSync(dir + "-old")) {
            fs.renameSync(dir, dir + "-old");
            if (mode !== "lost") f.service({ pid: mode === "replaced" ? 91 : 93 });
          }
          return false;
        };
      }
    }
    await assert.rejects(runProbe([], f.options), /search process/i);
    assert.equal(fs.readFileSync(f.options.out, "utf8"), '{"prior":true}\n', mode);
  }
});

test("binary overrides take precedence, including broken overrides", { skip: !linux }, async t => {
  const { runProbe } = await import("./availability_probe.mjs");
  const f = fixture(t);
  for (const name of ["one-search-mcp", "trafilatura", "yt-dlp", "archivebox"]) f.executable(name);
  f.executable("scraper");
  const developerBin = path.join(f.root, "other");
  fs.mkdirSync(developerBin);
  fs.writeFileSync(path.join(developerBin, "prek"), "", { mode: 0o755 });
  fs.writeFileSync(path.join(developerBin, "gallery-dl"), "", { mode: 0o755 });
  f.options.operatorPath = developerBin;
  f.service({ env: { PATH: f.bin, ONE_SEARCH_BIN: f.bin, TRAFILATURA_BIN: f.executable("no", 0o600),
    SCRAPLING_BIN: "scraper", YTDLP_BIN: "", ARCHIVEBOX_BIN: "/nonexistent/adapter",
    FIRECRAWL_URL: "  ", SEARXNG_GLOBAL_FRANKFURT_URL: "https://example.org" } });
  const result = await runProbe(["--check"], f.options);
  for (const tool of ["search.one_search", "fetch.trafilatura", "media.ytdlp", "archive.archivebox",
    "download.gallery_dl", "fetch.firecrawl"]) {
    assert.equal(result.unavailable[tool].available, false, tool);
  }
  for (const tool of ["fetch.scrapling", "developer.prek", "search.searxng_global"]) {
    assert.equal(result.unavailable[tool], undefined, tool);
  }
  const one = await runProbe(["--check", "search.one_search"], f.options);
  assert.deepEqual(one, { tool: "search.one_search", configured: false });
  assert.doesNotMatch(JSON.stringify(result), /nonexistent|example\.org|private-setting/);
});

test("refresh uses the service PATH, publishes only unavailable tools and retains permissions", { skip: !linux }, async t => {
  const { runProbe } = await import("./availability_probe.mjs");
  const f = fixture(t);
  f.executable("one-search-mcp");
  f.service({ env: { PATH: f.bin, GALLERY_DL_BIN: f.executable("gallery"), ONE_SEARCH_BIN_UNUSED: "secret" } });
  const { out } = f.options;
  fs.chmodSync(out, 0o640);
  const before = fs.statSync(out);
  const result = await runProbe([], f.options);
  const missing = JSON.parse(fs.readFileSync(out, "utf8"));
  assert.notEqual(fs.statSync(out).ino, before.ino);
  assert.equal(fs.statSync(out).mode & 0o777, 0o640);
  assert.equal(missing["search.one_search"], undefined);
  assert.equal(missing["download.gallery_dl"], undefined);
  assert.equal(missing["search.openserp"].available, false);
  assert.doesNotMatch(JSON.stringify(missing), /secret|ONE_SEARCH_BIN_UNUSED/);
  assert.deepEqual(missing, result.unavailable);
});

test("reject symlinks and concurrent file changes, even when the service is healthy", { skip: !linux }, async t => {
  const { runProbe } = await import("./availability_probe.mjs");
  const f = fixture(t);
  f.service();
  const link = path.join(f.root, "link");
  fs.symlinkSync(f.options.out, link);
  await assert.rejects(runProbe([], { ...f.options, out: link }), /menu/i);
  f.options.isOpen = async () => { fs.writeFileSync(f.options.out, "new inventory"); return false; };
  await assert.rejects(runProbe([], f.options), /menu/i);
  assert.equal(fs.readFileSync(f.options.out, "utf8"), "new inventory");
});

test("a pinned single-tool update leaves other decisions intact", { skip: !linux }, async t => {
  const { runProbe } = await import("./availability_probe.mjs");
  const f = fixture(t);
  f.executable("one-search-mcp");
  f.service();
  const previous = {
    "search.one_search": {
      available: false, reason: "executor not installed/configured on Seattle (one-search-mcp, ONE_SEARCH_BIN unset)",
    },
    "fetch.scrapling": { available: false, reason: "operator hold" },
    "custom.other": { available: false, reason: "private reason" },
  };
  const original = JSON.stringify(previous);
  fs.writeFileSync(f.options.out, original);
  const digest = createHash("sha256").update(original).digest("hex");
  const args = ["--refresh-one", "search.one_search", "--expected-sha256"];
  await assert.rejects(runProbe([...args, "0".repeat(64)], f.options), /menu/i);
  await assert.rejects(runProbe(["--refresh-one", "fetch.scrapling", "--expected-sha256", digest], f.options), /menu/i);
  assert.equal(fs.readFileSync(f.options.out, "utf8"), original);
  const result = await runProbe([...args, digest], f.options);
  assert.deepEqual(result, { tool: "search.one_search", configured: true, published: true });
  const next = JSON.parse(fs.readFileSync(f.options.out, "utf8"));
  delete previous["search.one_search"];
  assert.deepEqual(next, previous);
  assert.doesNotMatch(JSON.stringify(result), /private reason|operator hold/);
});

test("ignore blank services, empty reads, malformed options and changed environments", { skip: !linux }, async t => {
  const { runProbe } = await import("./availability_probe.mjs");
  const f = fixture(t);
  const dir = f.service({ env: {} });
  await assert.rejects(runProbe(["--check"], f.options), /search process/i);
  for (const args of [["--refresh-one"], ["--check", "constructor"], ["--check", ""],
    ["--check", "search.one_search", "extra"], ["--refresh-one", "search.one_search", "--expected-sha256", "xyz"]]) {
    await assert.rejects(runProbe(args, f.options), /usage/i);
  }
  const env = path.join(dir, "environ");
  fs.writeFileSync(env, "PATH=/usr/bin\0");
  f.options.isOpen = async () => { fs.writeFileSync(env, "PATH=/bin\0"); return false; };
  await assert.rejects(runProbe([], f.options), /search process/i);
  assert.equal(fs.readFileSync(f.options.out, "utf8"), '{"prior":true}\n');
});
