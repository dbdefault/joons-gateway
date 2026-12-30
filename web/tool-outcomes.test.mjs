import assert from "node:assert/strict";
import { test } from "node:test";
import { pathToFileURL } from "node:url";
import { resolve } from "node:path";
import * as feedback from "./feedback.mjs";

// Also run this suite with an explicit staged adapter to exercise the private
// dispatch and formatting path, without importing a server or binding a port.
const adapter = process.argv[2] ? await import(pathToFileURL(resolve(process.argv[2]))) : null;
const rg = "notes.search_rg";
const zero = {
  program: "ripgrep (fallback: Obsidian app search not used)",
  exit_code: 1, matches: [], stdout: "", stderr: "", truncated: false,
  folder: "notes", rg_ms: 11
};
const trace = {
  request_id: "21865bc6-f2de-4a48-832d-f952f23a2197",
  requested_host: "PC", resolved_host: "PC", executed_on: null,
  host_os: null, phase: "dispatch", outcome: "error",
  elapsed_ms: 3, dispatch_ms: 1, audit_recorded: true
};
function run(name, data, overrides = {}) {
  const original = {
    structuredContent: data,
    content: [{ type: "text", text: JSON.stringify(data), annotations: { priority: 0.8 } },
              { type: "text", text: "separate evidence" }],
    _meta: { receipt: 27 }, isError: false, ...overrides
  };
  const snapshot = structuredClone(original);
  const out = adapter ? adapter.normalizeToolResult(name, {}, original)
                      : feedback.emptySearchResult(name, original);
  assert.deepEqual(original, snapshot);
  return out;
}
function missing(path, extra = {}) {
  return {
    code: -32602, data: { joons_trace: trace },
    message: "MCP error -32602: invalid arguments for module 'joons-files': path does not exist: " + path,
    ...extra
  };
}
function listing(path, err = missing(path)) {
  const args = { path };
  if (!adapter) return feedback.directoryFailure(args, err);
  const reply = adapter.validateToolInput("files.list", args) ||
    adapter.toStructuredToolError("files.list", args, err);
  const result = feedback.formatFailure(adapter.normalizeToolResult("files.list", args, reply));
  assert.equal(result.isError, true);
  assert.deepEqual(JSON.parse(result.content[0].text), result.structuredContent);
  return result.structuredContent;
}

for (const [name, program] of [[rg, zero.program], [rg, "ripgrep"], [rg, "rg"], ["files.search", "rg"]]) {
  test(name + " empty response with " + program, () => {
    const res = run(name, { ...zero, program });
    const d = res.structuredContent;
    assert.equal(res.isError, false);
    assert.deepEqual(d, { ...zero, program, ok: true, match_count: 0 });
    assert.deepEqual(JSON.parse(res.content[0].text), d);
    assert.equal(res.content[0].annotations.priority, 0.8);
    assert.equal(res.content[1].text, "separate evidence");
    assert.deepEqual(res._meta, { receipt: 27 });
  });
}
test("text-only JSON stays machine readable", () => {
  const res = run(rg, zero, { structuredContent: undefined });
  assert.equal(res.isError, false);
  assert.equal(res.structuredContent.ok, true);
  assert.deepEqual(JSON.parse(res.content[0].text), res.structuredContent);
});
test("do not discard an independent text block", () => {
  const res = run(rg, zero, { content: [{ type: "text", text: "keep this note" }] });
  assert.equal(res.content[1]?.text, "keep this note");
  assert.deepEqual(JSON.parse(res.content[0].text), res.structuredContent);
});
test("positive results and page cursors are untouched", () => {
  const d = { ...zero, exit_code: 0, matches: [{ relative_path: "file.md" }],
    stdout: "one", truncated: true, next_offset: "more" };
  const res = run(rg, d);
  if (adapter) {
    assert.equal(res.isError, false);
    assert.deepEqual(res.structuredContent, d);
  } else assert.equal(res, null);
});
for (const [label, delta, wrapper = {}, name = rg] of [
  ["regex error", { exit_code: 2, stderr: "rg: regex parse error" }],
  ["exit two without stderr", { exit_code: 2 }],
  ["diagnostic", { stderr: "permission denied" }],
  ["partial", { truncated: true }], ["cursor", { next_offset: "a" }],
  ["unrelated", { program: "large" }], ["other tool", { program: "rg" }, {}, "exec.run"],
  ["contradictory output", { stdout: "hit" }], ["reported hit", { matches: [{}] }],
  ["no matches field", { matches: undefined }], ["missing stderr", { stderr: undefined }],
  ["contradictory count", { match_count: 1 }], ["typed failure", { error_code: "IO_ERROR" }],
  ["error reason", { reason_code: "UNTRUSTED_MOUNT" }], ["interrupted", { timed_out: true }],
  ["reported partial", { partial: true }], ["malformed success", { ok: "false" }],
  ["explicit failure", { ok: false }], ["MCP failure", {}, { isError: true }],
  ["failed files search", { program: "rg", ok: false }, {}, "files.search"]
]) {
  test("retain failure for " + label, () => {
    const res = run(name, { ...zero, ...delta }, wrapper);
    if (!adapter) return assert.equal(res, null);
    assert.equal(res.isError, true);
    assert.equal(res.structuredContent.ok, false);
    assert.equal(res.structuredContent.stderr, { ...zero, ...delta }.stderr);
    assert.equal(res.structuredContent.reason_code, delta.error_code ?? delta.reason_code ?? "NON_ZERO_EXIT");
  });
}

for (const path of ["/vault/.obsidian", "D:\\Vault\\.obsidian\\", "/vault/.obsidian/"]) {
  test("missing optional settings at " + path, () => {
    const d = listing(path);
    assert.equal(d.ok, false);
    assert.equal(d.reason_code, "PATH_NOT_FOUND");
    assert.equal(d.error_code, "PATH_NOT_FOUND");
    assert.equal(d.optional_settings, true);
    assert.match(d.hint, /may.*default/i);
    assert.match(d.hint, /notes\.guide/);
    assert.match(d.hint, /custom/i);
    assert.deepEqual(d.joons_trace, trace);
  });
}
test("ordinary missing directory, including a name that resembles a tool error", () => {
  for (const path of ["/vault/unknown tool argument", "/vault/.obsidian-old", "/vault/.obsidian/themes"]) {
    const d = listing(path);
    assert.equal(d.reason_code, "PATH_NOT_FOUND");
    assert.equal(d.optional_settings, undefined);
    assert.doesNotMatch(d.hint, /default/i);
  }
});
test("honor the typed directory result across module versions", () => {
  for (const code of ["FILE_NOT_FOUND", "PARENT_DIRECTORY_NOT_FOUND", "PATH_NOT_FOUND"]) {
    const path = "/vault/.obsidian";
    const d = listing(path, missing(path, { message: code + ": check path or use create",
      data: { error_code: code, reason_code: code, joons_trace: trace, debug: "excluded" } }));
    assert.equal(d.reason_code, "PATH_NOT_FOUND");
    assert.equal(d.module_error_code, code);
    assert.deepEqual(d.joons_trace, trace);
    assert.doesNotMatch(JSON.stringify(d), /excluded|use create/);
    if (code === "PARENT_DIRECTORY_NOT_FOUND") {
      assert.equal(d.optional_settings, undefined);
      assert.match(d.hint, /parent/i);
    } else assert.equal(d.optional_settings, true);
  }
});
test("blank and malformed paths remain invalid", () => {
  for (const path of ["", "   ", null, undefined, 0, "a\0b"]) {
    const d = listing(path);
    if (adapter) assert.equal(d.reason_code, "INVALID_ARGUMENTS");
    else assert.equal(d, null);
  }
});
test("do not infer a path error from a diagnostic substring, another path or a conflicting code", () => {
  const path = "/vault/.obsidian";
  for (const err of [missing("/other"), missing(path, { code: -32603 }),
    missing(path, { message: "unsupported list mode 'path does not exist: " + path + "'" }),
    missing(path, { message: "expected a directory" }),
    missing(path, { data: { error_code: "PERMISSION_DENIED" } }),
    missing(path, { data: { error_code: "FILE_NOT_FOUND", reason_code: "TIMEOUT" } })]) {
    const d = listing(path, err);
    assert.notEqual(d?.reason_code, "PATH_NOT_FOUND");
    assert.equal(d?.optional_settings, undefined);
    if (adapter && err.data?.error_code === "PERMISSION_DENIED")
      assert.equal(d.reason_code, "PERMISSION_DENIED");
  }
});
if (adapter) test("unchanged successful listing and unrelated tool", () => {
  const d = { entries: [], truncated: false };
  assert.deepEqual(run("files.list", d).structuredContent, d);
  const path = "/vault/.obsidian";
  const err = adapter.toStructuredToolError("files.read", { path }, missing(path));
  assert.notEqual(err.structuredContent.reason_code, "PATH_NOT_FOUND");
});
if (adapter) test("the tool catalog explains both outcomes once", () => {
  const source = { tools: [
    { name: "files.list", description: "List a directory. A missing path is FILE_NOT_FOUND." },
    { name: "notes.search_rg", description: "Search notes." }
  ] };
  const enriched = adapter.enrichCatalog(source);
  assert.match(enriched.tools[0].description, /PATH_NOT_FOUND/);
  assert.doesNotMatch(enriched.tools[0].description, /FILE_NOT_FOUND/);
  assert.match(enriched.tools[1].description, /match_count/);
  assert.deepEqual(adapter.enrichCatalog(enriched), enriched);
});
