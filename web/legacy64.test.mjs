import test from "node:test";
import assert from "node:assert/strict";
import {MAX_REQUEST_BYTES} from "./feedback.mjs";
import {mcpBodyParser, withWriteLimits, rejectOversizeWrite} from "./legacy64.mjs";

test("The legacy MCP route uses the shared byte cap and only handles parser failures", () => {
  let created = 0;
  const express = {
    json(options) {
      created++;
      assert.deepEqual(options, {limit: MAX_REQUEST_BYTES});
      return (req, _res, done) => done(req.failure);
    }
  };
  const parse = mcpBodyParser(express);
  function invoke(failure) {
    const events = [];
    const response = {
      status(status) { events.push(status); return this; },
      json(value) { events.push(value); }
    };
    parse({failure}, response, error => events.push(error ?? "continue"));
    return events;
  }
  assert.deepEqual(invoke(), ["continue"]);
  for (const [type, status, code] of [
    ["entity.too.large", 413, "REQUEST_TOO_LARGE"],
    ["entity.parse.failed", 400, "INVALID_JSON"]
  ]) {
    const events = invoke({type, body: "never echo body"});
    assert.equal(events.length, 2);
    assert.equal(events[0], status);
    assert.equal(events[1].error_code, code);
    assert.equal(events[1].max_request_bytes, 2 * 1024 * 1024);
    assert.doesNotMatch(JSON.stringify(events), /never echo body/);
  }
  const other = {type:"charset.unsupported", status:415};
  assert.deepEqual(invoke(other), [other]);
  assert.equal(created, 1);
});

test("A request fitting the JSON cap still checks decoded write bytes before dispatch", () => {
  const exact = "한".repeat(349525) + "a";
  assert.equal(Buffer.byteLength(exact), 1048576);
  for (const name of ["files.write", "notes.write", "wiki.write"]) {
    assert.equal(rejectOversizeWrite(name, {content:exact}), null);
    const response = rejectOversizeWrite(name, {content:exact+"b"});
    assert.equal(response.isError, true);
    const data = response.structuredContent;
    assert.deepEqual(JSON.parse(response.content[0].text), data);
    assert.equal(data.error_code, "CONTENT_TOO_LARGE");
    assert.equal(data.reason_code, data.error_code);
    assert.equal(data.content_bytes, 1048577);
    assert.equal(data.write_attempted, false);
    assert.equal(data.recommended_chunk_bytes, name === "wiki.write" ? undefined : 65536);
    assert.doesNotMatch(response.content[0].text, /한/);
    assert.equal(rejectOversizeWrite(name, {content:123}), null);
    assert.equal(rejectOversizeWrite(name, null), null);
  }
  assert.equal(rejectOversizeWrite("files.read", {content:exact+"b"}), null);
});

test("Legacy tool lists keep metadata and include the correct write guidance once", () => {
  const tools = ["notes.read","files.write","notes.write","wiki.write"].map(name =>
    Object.freeze({name, description:"Original.", annotations:{readOnlyHint:name==="notes.read"}}));
  const input = Object.freeze({tools:Object.freeze(tools), nextCursor:"more"});
  const result = withWriteLimits(input);
  assert.deepEqual(withWriteLimits(result), result);
  assert.equal(result.nextCursor, "more");
  assert.equal(result.tools[0], input.tools[0]);
  for (let i=1; i<tools.length; i++) {
    const t = result.tools[i];
    assert.equal(t.name, tools[i].name);
    assert.equal(t.annotations, tools[i].annotations);
    assert.equal(tools[i].description,"Original.");
    assert.match(t.description,/^Original\. Maximum|^Original\. Use an absolute/);
    assert.match(t.description,/2 MiB JSON body/);
  }
  assert.match(result.tools[1].description,/expected_version/);
  assert.match(result.tools[2].description,/written_bytes_verified/);
  assert.doesNotMatch(result.tools[3].description,/append/i);
  assert.match(result.tools[3].description,/create-only/);
  assert.deepEqual(withWriteLimits({tools:[]}), {tools:[]});
});
