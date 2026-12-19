import test from "node:test";
import assert from "node:assert/strict";
import { categoryToolList, resolveCategoryCall, isCategoryTool } from "./chatgpt_categories.mjs";

const sample = { tools: [
  { name: "gateway.info", description: "status", inputSchema: { type: "object", properties: {} }, annotations: { readOnlyHint: true } },
  { name: "notes.read", description: "read", inputSchema: { type: "object", properties: { path: { type: "string" } } }, annotations: { readOnlyHint: true } },
  { name: "notes.write", description: "write", inputSchema: { type: "object", properties: {} }, annotations: { readOnlyHint: false } },
  { name: "wiki.sources", description: "sources", inputSchema: { type: "object", properties: {} }, annotations: { readOnlyHint: true } },
  { name: "browser.aside", description: "aside", inputSchema: { type: "object", properties: {} }, annotations: { readOnlyHint: false } },
  { name: "screen.grim", description: "shot", inputSchema: { type: "object", properties: {} }, annotations: { readOnlyHint: true } },
]};

test("only large categories are exposed", () => {
  const listed = categoryToolList(sample);
  assert.deepEqual(listed.tools.map(t => t.name), ["joons_gateway", "joons_obsidian", "joons_hands"]);
  assert.ok(listed.tools.every(t => !t.name.includes(".")));
});

test("category without tool lists medium categories and inner tools", () => {
  const resolved = resolveCategoryCall("joons_obsidian", {}, sample);
  assert.equal(resolved.kind, "list");
  assert.equal(resolved.result.structuredContent.total, 3);
  assert.deepEqual(Object.keys(resolved.result.structuredContent.groups), ["notes 노트", "wiki 위키"]);
});

test("category with tool resolves to the real inner tool", () => {
  const resolved = resolveCategoryCall("joons_obsidian", { tool: "notes_read", arguments: { path: "a.md" } }, sample);
  assert.deepEqual(resolved, { kind: "call", name: "notes.read", arguments: { path: "a.md" } });
});

test("tool from another category is rejected", () => {
  const resolved = resolveCategoryCall("joons_obsidian", { tool: "browser.aside" }, sample);
  assert.equal(resolved.kind, "error");
  assert.equal(isCategoryTool("joons_hands"), true);
  assert.equal(isCategoryTool("notes_read"), false);
});

test("unavailable executor is marked and args are compact", () => {
  const availability = { "browser.aside": { available: false, reason: "aside not installed on Seattle" } };
  const listed = categoryToolList(sample, availability);
  assert.match(listed.tools.find(t => t.name === "joons_hands").description, /사용불가 1개/);
  const resolved = resolveCategoryCall("joons_hands", {}, sample, availability);
  assert.equal(resolved.result.structuredContent.unavailable, 1);
  const tools = Object.values(resolved.result.structuredContent.groups).flat();
  const aside = tools.find(t => t.name === "browser.aside");
  assert.equal(aside.available, false);
  assert.match(aside.unavailable_reason, /aside/);
  assert.equal(aside.input_schema, undefined);
  assert.deepEqual(aside.args, {});
  const grim = tools.find(t => t.name === "screen.grim");
  assert.equal(grim.available, undefined);
});

test("compact args keep type, enum and required", () => {
  const tools = { tools: [{ name: "exec.run", description: "run",
    inputSchema: { type: "object", properties: { command: { type: "string", description: "x" },
      target_pc: { type: "string", enum: ["JOONS-BRAIN", "JOONS-SEATTLE"] } }, required: ["command"] },
    annotations: { readOnlyHint: false } }] };
  const resolved = resolveCategoryCall("joons_exec", {}, tools);
  const entry = Object.values(resolved.result.structuredContent.groups).flat()[0];
  assert.deepEqual(entry.args, { command: "string", target_pc: "string:JOONS-BRAIN|JOONS-SEATTLE" });
  assert.deepEqual(entry.required, ["command"]);
});

test("show selectors in oneOf input without marking host id globally required", () => {
  const inputSchema = { oneOf: [
    { properties: { scope: { const: "local" } } },
    { properties: { scope: { const: "host" }, id: { type: "string" } }, required: ["id"] },
    { properties: { scope: { const: "fleet" } } },
  ] };
  const listing = resolveCategoryCall("joons_check", {}, { tools: [{ name: "check.status", inputSchema }] });
  const [entry] = Object.values(listing.result.structuredContent.groups).flat();
  assert.deepEqual(entry.args, { scope: "string:local|host|fleet", id: "string" });
  assert.equal(entry.required, undefined);
});
