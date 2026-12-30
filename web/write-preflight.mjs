// Local, size-only inspection of one UTF-8 MCP request. No dispatch or file mutation.
import {readFileSync} from "node:fs";
import {pathToFileURL} from "node:url";
import {MAX_CONTENT_BYTES, MAX_REQUEST_BYTES, RECOMMENDED_CHUNK_BYTES} from "./feedback.mjs";

const guidance = new Map([
  ["files.write", "Before each append use the latest version_token as expected_version for the same PC and path. Verify the stored bytes after any uncertain result."],
  ["notes.write", "Keep the same host, vault and path. If supported, use the latest verified version_token as expected_version for each append. Verify written_bytes_verified and verify_state. Read back the saved prefix before resuming."],
  ["wiki.write", "A wiki page must fit in one create request. Never split it into append calls."]
]);
const previewLimit = 256;
const invalid = () => ({fits:false, action:"CHECK_INPUT"});
const object = value => value !== null && typeof value === "object" && !Array.isArray(value);
const bytes = value => Buffer.byteLength(value, "utf8");

function writeCall(params) {
  if (!object(params) || !object(params.arguments)) return;
  let {name, arguments:args} = params;
  if (name === "menu.call") {
    name = args.name;
    args = args.arguments;
  } else if (name === "joons_files" || name === "joons_obsidian") {
    if (typeof args.tool !== "string") return;
    const tool = args.tool.replace("_write", ".write");
    if ((tool === "files.write") !== (name === "joons_files")) return;
    name = tool;
    args = args.arguments;
  }
  if (!guidance.has(name) || !object(args) || typeof args.content !== "string" ||
      !args.content.isWellFormed() || typeof args.path !== "string" || !args.path) return;
  if (name === "wiki.write" ? args.mode !== undefined : !["create", "append"].includes(args.mode)) return;
  if (args.expected_version !== undefined && (name === "wiki.write" || args.mode !== "append" ||
      typeof args.expected_version !== "string" || !/^sha256:[a-f0-9]{64}$/.test(args.expected_version))) return;
  return {name, args};
}

// Mutate only the local JSON.parse result. The caller's bytes are never changed.
function splitPlan(message, name, args, limit) {
  const {content, mode} = args;
  args.content = "";
  const overhead = next => {
    args.mode = next;
    // Reserve the wire size of a fresh version. Never return a token or request.
    if (name !== "wiki.write" && next === "append") args.expected_version = "sha256:" + "0".repeat(64);
    return bytes(JSON.stringify(message));
  };
  const first = overhead(mode), later = overhead("append");
  const parts = [];
  let start = 0, end = 0, body = first, count = 0;
  function finish() {
    if (count < previewLimit) {
      parts.push({mode:count ? "append" : mode, start_byte:start, end_byte:end, request_bytes:body});
    }
    count++;
    start = end;
    body = later;
  }
  for (const point of content) {
    const raw = bytes(point);
    // Quotes, backslashes and control characters grow during serialization.
    const encoded = bytes(JSON.stringify(point)) - 2;
    if (end - start + raw > RECOMMENDED_CHUNK_BYTES || body + encoded > limit) {
      if (end === start) return {action:"NO_ROOM"};
      finish();
      if (body + encoded > limit) return {action:"NO_ROOM"};
    }
    end += raw;
    body += encoded;
  }
  if (end === start) return {action:"NO_ROOM"};
  finish();
  return {action:"SPLIT_AND_RECHECK", part_count:count, parts, truncated:count > parts.length};
}

export function checkWriteBody(body, limit = MAX_REQUEST_BYTES) {
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > MAX_REQUEST_BYTES) return invalid();
  if (typeof body !== "string" || !body.isWellFormed()) return invalid();
  let message;
  try { message = JSON.parse(body); } catch { return invalid(); }
  if (message?.jsonrpc !== "2.0" || message.method !== "tools/call") return invalid();
  const call = writeCall(message.params);
  if (!call) return invalid();
  const {name, args} = call;
  const request = bytes(body), content = bytes(args.content);
  const result = {
    tool:name, request_bytes:request, content_bytes:content,
    max_request_bytes:limit, max_content_bytes:MAX_CONTENT_BYTES,
    fits:request <= limit && content <= MAX_CONTENT_BYTES,
    guidance:"Size check only. Recheck the exact serialized body before each call. " + guidance.get(name)
  };
  if (result.fits) return {...result, action:"WITHIN_LIMITS"};
  if (content <= MAX_CONTENT_BYTES && bytes(JSON.stringify(message)) <= limit) {
    return {...result, action:"COMPACT_AND_RECHECK"};
  }
  if (name === "wiki.write") return {...result, action:"REDUCE_PAGE"};
  return {...result, ...splitPlan(message, name, args, limit)};
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  let result = invalid();
  const [limit, ...rest] = process.argv.slice(2);
  if (!rest.length && (limit === undefined || /^[1-9][0-9]*$/.test(limit))) {
    try {
      const raw = new TextDecoder("utf8", {fatal:true, ignoreBOM:true}).decode(readFileSync(0));
      result = checkWriteBody(raw, limit === undefined ? MAX_REQUEST_BYTES : Number(limit));
    } catch {
      // Parser errors can include a fragment of the input. Never echo them.
      result = invalid();
    }
  }
  process.stdout.write(JSON.stringify(result) + "\n");
  process.exitCode = result.action === "CHECK_INPUT" ? 2 : result.fits ? 0 : 1;
}
