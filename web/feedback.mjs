import {BlockList,isIP} from 'node:net';
import {isDeepStrictEqual} from "node:util";

// The HTTP parser sees the complete serialized request. The tool limit
// applies separately to the UTF-8 content after JSON decoding.
export const MAX_REQUEST_BYTES = 2 * 1024 * 1024;
export const MAX_CONTENT_BYTES = 1024 * 1024;
export const RECOMMENDED_CHUNK_BYTES = 64 * 1024;
const writeTools = new Set(["files.write", "notes.write", "wiki.write"]);

function sizeAdvice(name) {
  if (name === "wiki.write") {
    return "Wiki pages are create-only. Reduce the page to fit in one request.";
  }
  return "If needed, split at character boundaries into UTF-8 chunks of at most 64 KiB. Verify each write before continuing.";
}

export function webWriteHint(name) {
  if (!writeTools.has(name)) return "";
  const limits = " Maximum 1 MiB UTF-8 content, 2 MiB JSON body. On HTTP 413 check the serialized request size and any smaller proxy limit. ";
  const advice = limits + sizeAdvice(name);
  if (name === "wiki.write") {
    return " Use an absolute dedicated wiki vault. Source repository aliases are rejected. Check absolute_path in the receipt." + advice;
  }
  const mode = name === "files.write"
    ? " Create once then use files.write append with expected_version set to the latest successful version_token for that PC and path. Only fetch files.read mode=info if the token is missing."
    : " Create once then use notes.write append on the same host, vault and path. If supported, set expected_version to the latest verified version_token. Check written_bytes_verified and verify_state.";
  return advice + mode + " On timeout or uncertain write, verify content before retrying.";
}

export function contentLimitError(name, content) {
  if (!writeTools.has(name) || typeof content !== "string") return null;
  const bytes = Buffer.byteLength(content, "utf8");
  if (bytes <= MAX_CONTENT_BYTES) return null;
  return {
    ok:false, error_code:"CONTENT_TOO_LARGE", write_attempted:false,
    content_bytes:bytes, max_content_bytes:MAX_CONTENT_BYTES, max_request_bytes:MAX_REQUEST_BYTES,
    ...(name === "wiki.write" ? {} : {recommended_chunk_bytes:RECOMMENDED_CHUNK_BYTES}),
    error:"No write attempted. " + sizeAdvice(name)
  };
}

export function requestBodyError(large) {
  const code = large ? "REQUEST_TOO_LARGE" : "INVALID_JSON";
  const detail = large
    ? "Reduce the entire serialized JSON request to at most 2 MiB UTF-8, including escapes and metadata."
    : "Send valid JSON.";
  return {ok:false, error_code:code, reason_code:code,
    max_request_bytes:MAX_REQUEST_BYTES, display_error:code + ": " + detail};
}

// Mirror the Gateway allowlist. Rebuild the response instead of copying error.data.
const fileReasons = new Set([
  "VAULT_NOT_FOUND", "WIKI_ROOT_REQUIRED", "FILE_NOT_FOUND", "PARENT_DIRECTORY_NOT_FOUND",
  "FILE_ALREADY_EXISTS", "BINARY_FILE", "INVALID_PATH", "VERSION_MISMATCH", "WRITE_OUTCOME_UNKNOWN",
  "EXECUTABLE_NOT_FOUND", "NOT_CONFIGURED", "PERMISSION_DENIED", "UNTRUSTED_MOUNT",
  "NOT_FOUND", "TIMEOUT", "IO_ERROR"
]);

function fileMessage(err) {
  let message = String(err?.message ?? err);
  // Only peel known transport prefixes at the start. A filename or an input
  // diagnostic can itself contain ": FILE_NOT_FOUND: " later in the message.
  const wrapper = /^(?:MCP error -3260[23]|Mcp error: -3260[23]|remote call(?: failed)? on (?:host )?'[^'\r\n]{1,128}'(?: \(no fallback\))?|invalid arguments for module 'joons-(?:files|obsidian)'|module error(?: \(joons-(?:files|obsidian)\))?|downstream call failed):\s+/;
  for (let i=0; i<6; i++) {
    const head=wrapper.exec(message);
    if (!head) break;
    message=message.slice(head[0].length);
  }
  return message;
}

// Copy only gateway-owned call metadata. Never spread an upstream error
// object into either the structured result or its text mirror.
function fileErrorTrace(t) {
  if (!t || typeof t !== "object" || Array.isArray(t)) return null;
  const {request_id,requested_host,resolved_host,executed_on,host_os,
    outcome,phase,elapsed_ms,dispatch_ms,audit_recorded} = t;
  const label = value => value === null ||
    (typeof value === "string" && value.length <= 128 && /^[\p{L}\p{N}._-]+$/u.test(value));
  if (typeof request_id !== "string" || request_id.length !== 36 ||
      !/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(request_id) ||
      ![requested_host,resolved_host,executed_on].every(label) ||
      (executed_on !== null && executed_on !== resolved_host) ||
      ![null,"linux","windows","macos"].includes(host_os) ||
      outcome !== "error" || !["routing","approval","dispatch","response"].includes(phase) ||
      typeof audit_recorded !== "boolean" ||
      !Number.isSafeInteger(elapsed_ms) || elapsed_ms < 0 ||
      (dispatch_ms !== null && (!Number.isSafeInteger(dispatch_ms) ||
        dispatch_ms < 0 || dispatch_ms > elapsed_ms))) return null;
  return {request_id,requested_host,resolved_host,executed_on,host_os,
    outcome,phase,elapsed_ms,dispatch_ms,audit_recorded};
}

export function fileFailureData(err) {
  if (err?.code != null && err.code !== -32602 && err.code !== -32603) return null;
  const message = fileMessage(err);
  let code;
  const trace = fileErrorTrace(err?.data?.joons_trace);
  const traceOnly = trace && Object.keys(err.data).length === 1 && Object.hasOwn(err.data,"joons_trace");
  if (err?.data != null && !traceOnly) {
    const d = err.data;
    if (typeof d !== "object" || Array.isArray(d) || !Object.hasOwn(d,"error_code")) return null;
    code = d.error_code;
    if (Object.hasOwn(d,"reason_code") && d.reason_code !== code) return null;
  } else {
    // Older Files servers use this exact sentence without a typed code.
    const legacy = "version mismatch; read the file before retrying";
    code = message === legacy ? "VERSION_MISMATCH" : /^([A-Z_]+)(?=:|$)/.exec(message)?.[1];
  }
  if (!fileReasons.has(code)) return null;
  const data = {ok:false, error_code:code, reason_code:code, message:message.slice(0,512)};
  if (trace) data.joons_trace = trace;
  if (code === "BINARY_FILE") {
    data.hint = "Use files.read mode=info to get the size and SHA-256 without opening a text preview.";
  } else if (code === "VERSION_MISMATCH") {
    data.hint = "Review the current contents on the same PC and path. Use a complete notes.read in the original vault or files.read mode=info with the authorized absolute path before choosing a new version_token.";
  } else if (code === "WRITE_OUTCOME_UNKNOWN") {
    data.hint = "The data may already have been written. Read back the saved content before deciding whether to retry.";
  }
  return data;
}

// Normalize only an unambiguous directory miss. The older Files module
// sends an untyped -32602, so require the exact diagnostic for this request.
// The typed module distinguishes a missing parent. Do not advise file creation.
export function directoryFailure(args, err) {
  const path = args?.path;
  if (typeof path !== "string" || !path.trim() || path.includes("\0") ||
      err?.code !== -32602) return null;
  const data = err.data;
  const trace = fileErrorTrace(data?.joons_trace);
  const typed = data?.error_code;
  if (typed !== undefined) {
    if (typeof data !== "object" || Array.isArray(data) || !Object.hasOwn(data, "error_code") ||
        !["FILE_NOT_FOUND", "PARENT_DIRECTORY_NOT_FOUND", "PATH_NOT_FOUND"].includes(typed) ||
        (Object.hasOwn(data, "reason_code") && data.reason_code !== typed)) return null;
  } else {
    if (data != null && !(trace && Object.hasOwn(data, "joons_trace") && Object.keys(data).length === 1)) return null;
    if (fileMessage(err) !== "path does not exist: " + path) return null;
  }
  const parent = typed === "PARENT_DIRECTORY_NOT_FOUND";
  const optional = !parent && /(?:^|[\\/])\.obsidian[\\/]*$/.test(path);
  const hint = optional
    ? "Check the vault root and PC with notes.guide (topic=vaults). A custom configuration folder may be in use. If no override exists, default settings may apply. No folder was created."
    : "Verify the parent directory, path and target PC before listing again.";
  return {
    ok: false, error_code: "PATH_NOT_FOUND", reason_code: "PATH_NOT_FOUND",
    message: parent ? "Parent directory does not exist." : "Directory path does not exist.",
    hint, tool: "files.list",
    ...(args.target_pc ? { target_pc: args.target_pc } : {}),
    ...(typed ? { module_error_code: typed } : {}),
    ...(optional ? { optional_settings: true } : {}),
    ...(trace ? { joons_trace: trace } : {})
  };
}

// Resolve only explicit HTTP links. Do not open redirectors or guess opaque tokens.
function destination(value){
  if(typeof value!=="string")return null;
  try{
    const safe=s=>{if(!/^https?:\/\/[^/\\\s]/i.test(s))return null;
      const u=new URL(s);return u.username||u.password?null:u;};
    const u=safe(value);if(!u)return null;
    if(["www.bing.com","bing.com"].includes(u.hostname)&&u.pathname==="/ck/a"){
      const encoded=u.searchParams.get("u")||"";
      if(!/^a1[A-Za-z0-9_-]{3,8000}={0,2}$/.test(encoded))return null;
      return safe(Buffer.from(encoded.slice(2),"base64url").toString("utf8"));
    }
    if(["www.google.com","google.com"].includes(u.hostname)&&u.pathname==="/url")
      return safe(u.searchParams.get("url")||u.searchParams.get("q")||"");
    return u;
  }catch{return null;}
}

const asArray = value => Array.isArray(value) ? value : [];
const validCode = value => typeof value === "string" && /^[A-Z][A-Z0-9_]{1,80}$/.test(value);
const reasonOf = data => [data.reason_code, data.source_error_code, data.error_code].find(validCode);
const nonblank = value => typeof value === "string" && value.trim();

function firstJSON(result) {
  const block = result?.content?.[0];
  if (block?.type === "text" && typeof block.text === "string") {
    try { return JSON.parse(block.text); } catch {}
  }
}

// Replace only the JSON mirror. Other text and non-text blocks are independent evidence.
function withMirror(result, original, data) {
  const parts = [...asArray(result.content)];
  const text = JSON.stringify(data);
  if (parts[0]?.type === "text" && (!result.structuredContent ||
      parts[0].text === JSON.stringify(original) || isDeepStrictEqual(firstJSON(result), original))) {
    parts[0] = {...parts[0], text};
  } else {
    parts.unshift({type:"text", text});
  }
  return parts;
}

// ripgrep exit 1 is a completed search without matches. Files reports
// "rg" and Obsidian reports a display label. Never override a real failure,
// a truncated page or contradictory evidence from another program.
const rgLabels = new Set(["rg", "ripgrep", "ripgrep (fallback: Obsidian app search not used)"]);
export function emptySearchResult(name, result) {
  if ((name !== "notes.search_rg" && name !== "files.search") || result?.isError) return null;
  const d = result?.structuredContent ?? firstJSON(result);
  if (d?.exit_code !== 1 || !rgLabels.has(d.program) || (d.ok !== undefined && d.ok !== true) ||
      d.error_code || d.reason_code || d.source_error_code || d.error ||
      d.truncated !== false || d.partial || d.timed_out || d.next_offset || d.stdout !== "" ||
      typeof d.stderr !== "string" || d.stderr.trim() !== "" ||
      !Array.isArray(d.matches) || d.matches.length !== 0 ||
      (d.match_count !== undefined && d.match_count !== 0)) return null;
  const data = { ...d, ok: true, match_count: 0 };
  return { ...result, structuredContent: data, content: withMirror(result, d, data), isError: false };
}

// Preserve MCP failure semantics even if a connector normalizes error_code.
// For an explicit vault guide or a missing alias ask the same host once.
// A failed lookup cannot turn the original note error into a different result.
export async function vaultFeedback(forward,args,failure) {
  const original=failure?.structuredContent;
  const target=original?.executed_on || original?.joons_trace?.executed_on || args.target_pc || "JOONS-BRAIN";
  let lookup;
  try {
    lookup=await forward(c=>c.callTool({name:"notes.vaults",arguments:{target_pc:target}}));
  } catch(err) {
    if(!failure)throw err;
  }
  const page=lookup?.structuredContent ?? (lookup && firstJSON(lookup));
  const valid=page && !lookup.isError && page.ok!==false && (!page.executed_on || page.executed_on===target) &&
    Array.isArray(page.names) && page.names.every(n=>typeof n==="string") &&
    !page.truncated && page.names.length===page.total;
  if(!failure && !valid)return lookup;
  const payload=failure ? {...original,target_pc:target,
    ...(valid?{registered_names:page.names}:{}),
    hint:original.hint || "Use notes.vaults on this target for registered names. Specify vault and target_pc explicitly."}
    : {target_pc:target,registered_names:{[target]:page.names},
       usage:"Only this target is listed. Use notes.vaults on another target. notes.search_cli uses a running Obsidian vault name."};
  const result=failure||lookup;
  return {...result,structuredContent:payload,content:withMirror(result,original||page,payload)};
}

export function formatFailure(result) {
  if (!result?.isError) return result;
  const data = result.structuredContent ?? firstJSON(result);
  if (!data || typeof data !== "object" || Array.isArray(data)) return result;
  const code = reasonOf(data);
  if (!code) return result;
  const detail = [data.message, data.error, data.hint].find(nonblank);
  const message = detail?.startsWith(code) ? detail : detail ? code + ": " + detail : code;
  const payload = {...data, reason_code:code, display_error:nonblank(data.display_error) ? data.display_error : message, ok:false};
  return {...result, structuredContent:payload, content:withMirror(result,data,payload)};
}

const academicGuide = "For keyword searches use search.semantic_scholar on JOONS-SEATTLE with the server-side key. A first result can be commentary. Compare the title, authors, year and DOI. search.crossref returns candidates. Use fetch.jina on https://api.crossref.org/works/{doi} and compare the single record's message.DOI. Stop on 429.";

// Limit the convenience check to simple DOI names. The query and provider
// payload always go through unchanged, including unrecognized identifiers.
function plainDoi(value) {
  if (typeof value !== "string" || value.length > 512 ||
      !/^10\.\d{4,9}\/[-._;()/:A-Z0-9+]+$/i.test(value) ||
      value.split("/").some(s => !s || s === "." || s === "..")) return null;
  return value;
}

function workDoi(raw) {
  if (typeof raw !== "string" || !/^https:\/\/api\.crossref\.org\/works\/[^?#\s\\]+$/i.test(raw)) return null;
  try {
    return plainDoi(decodeURIComponent(raw.slice("https://api.crossref.org/works/".length)));
  } catch { return null; }
}

// The self-hosted reader can report HTTP 200 for a target error. Inspect the
// reader header first. An identifier in echoed URLs or references is no proof.
function verifyWork(requested_doi, d, failed) {
  const result = (status,hint) => ({requested_doi, status, exact_match:null, hint});
  const limited = () => result("rate_limited","Stop on a rate limit. Do not repeat this lookup.");
  const unavailable = () => result("upstream_error","The lookup failed. Leave the citation unverified.");
  const unknown = () => result("unverified","Check the complete single work and its message.DOI before citing.");
  const notFound = () => result("not_found","No record was found at this DOI. Do not substitute another paper.");
  if (d.http_status === 429 || d.target_http_status === 429) return limited();
  if (d.http_status === 200 && d.target_http_status === 404) return notFound();
  if (d.target_http_status != null && d.target_http_status !== 200) return unavailable();
  if (failed || d.ok !== true || d.http_status !== 200 || d.error_code) return unavailable();
  if (d.truncated || d.partial || d.empty || typeof d.raw_body !== "string") return unknown();
  let text = d.raw_body.trim();
  if (!text.startsWith("{")) {
    const header = /^Title:[^\r\n]*\r?\n\s*URL Source: ([^\s]+)\r?\n([\s\S]*?)^Markdown Content:\s*/m.exec(text);
    if (!header || header.index !== 0 || workDoi(header[1])?.toLowerCase() !== requested_doi.toLowerCase()) return unknown();
    const warning = header[2].trim();
    if (warning) {
      const code = /^Warning: Target URL returned error (\d{3})\b/.exec(warning)?.[1];
      if (code === "404") return notFound();
      if (code === "429") return limited();
      return code ? unavailable() : unknown();
    }
    text = text.slice(header[0].length);
  }
  let work;
  try { work = JSON.parse(text); } catch { return unknown(); }
  if (work?.data) {
    const {url, content, warning} = work.data;
    if (work.code !== 200 || warning || typeof content !== "string" ||
        workDoi(url)?.toLowerCase() !== requested_doi.toLowerCase()) return unknown();
    try { work = JSON.parse(content); } catch { return unknown(); }
  }
  const returned_doi = plainDoi(work?.message?.DOI);
  if (work?.status !== "ok" || work["message-type"] !== "work" || !returned_doi) return unknown();
  const exact_match = returned_doi.toLowerCase() === requested_doi.toLowerCase();
  return {requested_doi, returned_doi, exact_match, status:exact_match ? "exact_match" : "mismatch",
    hint:exact_match ? "DOI matched. Also verify title, authors, year and publication type." :
      "The returned DOI differs. Do not cite this record for the requested DOI."};
}

function paperFeedback(name,args,result) {
  const d = result?.structuredContent ?? firstJSON(result);
  if (!d || typeof d !== "object" || Array.isArray(d)) return result;
  let extra;
  if (name === "search.guide") {
    if (result.isError || d.ok !== true || typeof d.guide !== "string") return result;
    extra = {academic_guidance:academicGuide};
  } else if (name === "search.crossref") {
    if (result.isError || d.ok !== true || typeof args?.query !== "string") return result;
    const requested_doi = plainDoi(args.query.trim().replace(/^(?:doi:\s*|https:\/\/doi\.org\/)/i,""));
    if (!requested_doi) return result;
    extra = {doi_check:{status:"candidates_only", requested_doi, exact_match:null,
      lookup_url:"https://api.crossref.org/works/" + requested_doi,
      hint:"Keyword candidates only. Use fetch.jina on lookup_url and compare message.DOI before citing."}};
  } else {
    const doi = workDoi(args?.url);
    if (!doi) return result;
    extra = {doi_check:verifyWork(doi,d,result.isError)};
  }
  const data = {...d,...extra};
  return {...result, structuredContent:data, content:withMirror(result,d,data)};
}

// Environment replies may come from older modules. Do not reuse a transport
// envelope here. Its text, metadata or additional blocks can contain raw values.
const maskedValue = "[REDACTED]";
function safeDiagnostic(name,value) {
  if (typeof value !== "string") return false;
  switch (name.toUpperCase()) {
    case "OS": return value === "Windows_NT";
    case "PROCESSOR_ARCHITECTURE": return /^(AMD64|ARM64|x86|IA64|ARM)$/i.test(value);
    case "NUMBER_OF_PROCESSORS": return /^[1-9]\d{0,4}$/.test(value);
    default: return false;
  }
}

export function environmentResult(args,result) {
  const d=result?.structuredContent ?? firstJSON(result);
  const build=(data,isError)=>({isError,structuredContent:data,content:[{type:"text",text:JSON.stringify(data)}]});
  const host=typeof d?.executed_on==="string" && /^JOONS-[A-Z0-9-]{1,32}$/.test(d.executed_on)
    ? {executed_on:d.executed_on} : {};
  const fail=()=>{
    const reason=d?.reason_code ?? d?.error_code;
    const code=["INVALID_ARGUMENTS","PERMISSION_DENIED","ACCESS_DENIED","TIMEOUT","APPROVAL_REQUIRED",
      "SSH_FAILED","TOOL_ERROR","DEADLINE_EXCEEDED","INVALID_TARGET_PC"].includes(reason) ? reason : "ENV_RESULT_WITHHELD";
    const trace=fileErrorTrace(d?.joons_trace);
    const target=args?.target_pc;
    // Reconstruct a fixed explanation. The transport string can contain credentials.
    const handshake=typeof target==="string" && /^JOONS-(?:BRAIN|LAPTOP|DSKT|SOUL|SEATTLE|FRANKFURT|SHANGHAI|TOKYO)$/.test(target) &&
      typeof d?.message==="string" && d.message.startsWith("remote MCP handshake failed on host '"+target+"' (no fallback):");
    const message=handshake ? target+" remote MCP handshake failed (no fallback)." :
      code==="INVALID_ARGUMENTS" ? "Use a non-empty environment variable name or omit name." :
      "Environment lookup failed. Response details withheld to protect values.";
    return build({ok:false,error_code:code,reason_code:code,message,display_error:code+": "+message,
      ...host,...(trace ? {joons_trace:trace} : {})},true);
  };
  if (result?.isError || !d || d.ok===false || d.error_code || d.error || Array.isArray(d)) return fail();
  if (args?.name!==undefined) {
    const name=args.name;
    if (typeof name!=="string" || name!==d.name || !name.trim() || /[\x00-\x1f\x7f=]/.test(name) ||
        typeof d.present!=="boolean") return fail();
    const redacted=d.present && !safeDiagnostic(name,d.value);
    return build({name,present:d.present,value:!d.present?null:redacted?maskedValue:d.value,redacted,...host},false);
  }
  if (!d.variables || typeof d.variables!=="object" || Array.isArray(d.variables)) return fail();
  const entries=Object.keys(d.variables).filter(k=>k.length && k.length<=256 && !/[\x00-\x1f\x7f=]/.test(k));
  return build({variables:Object.fromEntries(entries.map(k=>[k,maskedValue])),redacted:true,...host},false);
}

function commandFeedback(result) {
  const d=result?.structuredContent ?? firstJSON(result);
  if (d?.timed_out !== true) {
    if (d?.timed_out!==false || d.exit_code!==null || result.isError || d.ok===false || reasonOf(d)) return result;
    const code="MISSING_EXIT_STATUS";
    const message="The command ended without an exit status. Check partial output before retrying.";
    const data={...d,ok:false,error_code:code,reason_code:code,message,display_error:code+": "+message};
    return {...result,isError:true,structuredContent:data,content:withMirror(result,d,data)};
  }
  const message="The command exceeded its deadline. Check any effects before running it again.";
  const data={...d,ok:false,error_code:"TIMEOUT",reason_code:"TIMEOUT",message,display_error:"TIMEOUT: "+message};
  return {...result,isError:true,structuredContent:data,content:withMirror(result,d,data)};
}


// Preflight is also used in front of older module builds. Keep rejected
// arguments out of messages. The field and its constraints are the evidence.
const terms = {
  "search.searxng_global.region":["seattle","frankfurt","tokyo"],
  "archive.archivebox.action":["add","list","status"],
  "search.perq.sort":["relevance","popular","votes","newest","verified","value","az"],
  "search.perq.audience":["startup","student","anyone","members"],
  "search.perq.status":["live","closed","all"],
  "search.perq.category":["agents-automation","dev-tools","llm-api","cloud-gpu","voice-audio","observability",
    "database-backend","image-video","vector-db","perk-marketplace","productivity","accelerator"],
  "search.perq.type":["free-tier","startup-program","signup-credit","student-education","marketplace-perk","promo-code","accelerator-perk"],
};
const windowsPC = host => ["JOONS-BRAIN","JOONS-LAPTOP","JOONS-DSKT"].includes(host);
const searxTool = name => name==="search.searxng_global" || name==="search.searxng_cn";
const timeTerms = ["day","week","month","year"];
function invalidField(field,advice,extra={}) {
  return {ok:false,error_code:"INVALID_ARGUMENTS",field,message:field+" "+advice,...extra};
}
function badChoice(field,values) {
  return invalidField(field,"must be one of "+values.join(", ")+".",{allowed_values:[...values]});
}
function integerBound(field,value,min,max=Number.MAX_SAFE_INTEGER) {
  if(value===undefined || (Number.isSafeInteger(value)&&value>=min&&value<=max))return null;
  return invalidField(field,"must be an integer from "+min+" to "+max+".",{minimum:min,maximum:max});
}
function optionProblem(name,{args,target_pc}) {
  if(!Array.isArray(args))return null;
  const batch=windowsPC(target_pc) && name.startsWith("browser.playwright");
  for(const [i,token] of args.entries()){
    const field="args["+i+"]";
    if(typeof token!=="string")return invalidField(field,"must be a string.");
    if(token.includes("\0"))return invalidField(field,"cannot contain a NUL character.");
    if(batch && /[\r\n]/.test(token))return invalidField(field,"cannot contain a newline in a Windows batch command.");
  }
  for(const [i,token] of args.entries()){
    if(token==="--")break;
    const field="args["+i+"]";
    const key=token.split("=",1)[0];
    const value=token===key?args[i+1]:token.slice(key.length+1);
    const location=token===key && typeof value==="string" && !value.startsWith("--")? "args["+(i+1)+"]":field;
    if(name==="browser.playwright_mcp" && key==="--port" &&
       (typeof value!=="string"||!/^\d{1,5}$/.test(value)||Number(value)>65535)){
      return invalidField(location,"requires --port with an integer from 0 to 65535.");
    }
    if(name==="browser.lightpanda" && key==="--timezone"){
      try{
        if(!value || !/^[A-Za-z][A-Za-z0-9_+/-]*$/.test(value))throw new RangeError();
        new Intl.DateTimeFormat("en",{timeZone:value});
      }catch{return invalidField(location,"requires --timezone with an IANA name such as Asia/Seoul or UTC.");}
    }
    if(name==="screen.maim" && key.startsWith("-") && /[^\x21-\x7e]/.test(key)){
      return invalidField(field,"contains a non-ASCII option name. Use --help for maim options.");
    }
  }
  return null;
}
// Syntactic guard only. Each worker must also check resolution and redirects
// at the network boundary, including when invoked without this adapter.
const nonPublic = new BlockList();
for(const [base,mask] of [["0.0.0.0",8],["10.0.0.0",8],["100.64.0.0",10],["127.0.0.0",8],
  ["169.254.0.0",16],["172.16.0.0",12],["192.0.0.0",24],["192.0.2.0",24],["192.88.99.0",24],
  ["192.168.0.0",16],["198.18.0.0",15],["198.51.100.0",24],["203.0.113.0",24],
  ["224.0.0.0",4],["240.0.0.0",4]]) nonPublic.addSubnet(base,mask,"ipv4");
for(const [base,mask] of [["::",96],["64:ff9b::",96],["64:ff9b:1::",48],
  ["100::",64],["2001::",32],["2001:db8::",32],["2002::",16],["fc00::",7],["fe80::",10],
  ["fec0::",10],["ff00::",8]]) nonPublic.addSubnet(base,mask,"ipv6");
function publicAddress(raw) {
  if(typeof raw!=="string")return null;
  let u;
  try{u=new URL(raw);}catch{return null;}
  if(!["http:","https:"].includes(u.protocol))return null;
  const host=u.hostname.replace(/^\[|\]$/g,"").replace(/\.$/,"");
  const family=isIP(host);
  const forbidden=family ? nonPublic.check(host,family===4?"ipv4":"ipv6") :
    (!host.includes(".") || /(^|\.)(?:localhost|local|internal|lan|home\.arpa)$/.test(host));
  if(forbidden || u.username || u.password)
    return {ok:false,error_code:"BLOCKED_URL",field:"url",message:"Use a public HTTP(S) destination without credentials."};
  return null;
}
function auditFilterProblem(args) {
  const error=(field,message,extra={})=>{
    const value=args[field];
    const received=typeof value==="number" && Number.isFinite(value) ? value :
      typeof value==="string" && (/^[A-Za-z0-9_-]{1,24}$/.test(value) ||
      /^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$/.test(value))
      ? value : null;
    return invalidField(field,message,{received,...extra});
  };
  for(const field of Object.keys(args)) {
    const value=args[field];
    switch(field) {
      case "limit":
        if(!Number.isSafeInteger(value) || value<1 || value>200)
          return error(field,"must be an integer between 1 and 200.",{minimum:1,maximum:200});
        break;
      case "request_id":
        if(typeof value!=="string" ||
           !/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(value))
          return error(field,"must be a lowercase version 4 UUID from a recorded gateway trace.");
        break;
      case "outcome": {
        const allowed_values=["ok","error","denied","approval_pending"];
        if(!allowed_values.includes(value))
          return error(field,"must be one of "+allowed_values.join(", ")+".",{allowed_values});
        break;
      }
      case "client_id":
        if(typeof value!=="string")return error(field,"must be a string.");
        break;
      case "tool_name": break; // The adapter also checks the current catalog.
      default: return invalidField("arguments","contains an unsupported audit filter.",{
        allowed_fields:["limit","request_id","outcome","client_id","tool_name"]});
    }
  }
  return null;
}
export function providerInput(name,args) {
  if(!args || typeof args!=="object")return null;
  if(name==="gateway.allow_callback" || name==="gateway.revoke"){
    const field=name==="gateway.allow_callback"?"uri":"client_id";
    if(!nonblank(args[field]))
      return invalidField(field,"must be a non-empty string.",Object.hasOwn(args,field)?{received:args[field]}:{});
  }
  if(name==="gateway.audit")return auditFilterProblem(args);
  if(name.startsWith("fetch.") && args.url!==undefined)return publicAddress(args.url);
  if(name==="exec.env" && Object.hasOwn(args,"name") &&
      (typeof args.name!=="string"||!args.name.trim()||/[\p{Cc}=]/u.test(args.name)||Buffer.byteLength(args.name)>256))
    return invalidField("name","must contain visible text without control characters or '=' and fit in 256 UTF-8 bytes.");
  if(name==="exec.run"){
    if(typeof args.command==="string" && !args.command.trim())return invalidField("command","must not be empty.");
    return integerBound("timeout_ms",args.timeout_ms,1,600000);
  }
  if(name==="feed.rsshub" && typeof args.route==="string" && args.route.includes("?")){
    const limits=new URLSearchParams(args.route.slice(args.route.indexOf("?")+1)).getAll("limit");
    if(limits.length>1||limits.some(x=>!/^\d+$/.test(x)||!Number.isSafeInteger(Number(x))))
      return invalidField("route.limit","must be a single non-negative integer.");
  }
  if(/^link\.(bt|music|transfer|ui)$/.test(name) && args.action!==undefined){
    const prefix=name.slice(5)+".";
    const action=args.action;
    if(typeof action!=="string" || !action.startsWith(prefix))
      return invalidField("action","must start with "+prefix,{expected_prefix:prefix});
    if(action===prefix)return invalidField("action","requires an action name after "+prefix);
    if(/[\s\p{Cc}]|\.\.|\.$/u.test(action))
      return invalidField("action","must not contain whitespace, controls or empty dot-separated segments.");
  }
  if(name==="link.devices" && Object.keys(args).length)
    return invalidField("arguments","must be empty for link.devices. This tool has no target_pc selector.");
  if(name==="link.calls" || name==="link.contacts")return integerBound("params.offset",args.params?.offset,0);
  if(name==="check.argus_query"){
    if(args.operation==="get_history_series")return integerBound("points",args.points,1,200);
    if(args.operation==="list_startup_items")return integerBound("offset",args.offset,0,10000);
  }
  if(name==="search.web")return integerBound("min_results",args.min_results,1);
  for(const key of Object.keys(terms)){
    const field=key.slice(name.length+1);
    if(key.startsWith(name+".") && Object.hasOwn(args,field) && !terms[key].includes(args[field]))return badChoice(field,terms[key]);
  }
  if(searxTool(name)){
    if(args.time_range!==undefined && !timeTerms.includes(args.time_range))return badChoice("time_range",timeTerms);
    if(typeof args.query==="string" && !args.query.trim())return invalidField("query","must not be blank.");
    return integerBound("pageno",args.pageno,1);
  }
  if(/^(browser|screen|hands)\./.test(name))return optionProblem(name,args);
  if(/^(notes|wiki)\./.test(name) && typeof args.path==="string"){
    const segments=args.path.split(/[\\/]/);
    if(!args.path.trim() || segments.some(x=>x && !x.trim()))
      return invalidField("path",name==="notes.list" ? "cannot be blank. Omit the optional folder to list the vault root." :
        name==="wiki.sources" ? 'cannot be blank. Use "." for the vault root.' : "cannot be blank.");
    if(windowsPC(args.target_pc)&&segments.some(x=>x!=="."&&x!==".."&&/[ .]$/.test(x)))
      return invalidField("path","contains a Windows component ending in a space or dot. Use its exact stored name.");
  }
  if(name==="notes.search_cli" && windowsPC(args.target_pc) && typeof args.query==="string" &&
      (args.query.length>4000 || Buffer.byteLength(args.query)>8000))
    return invalidField("query","exceeds the CLI limit of 4000 UTF-16 units or 8000 UTF-8 bytes. Use a shorter phrase.");
  if(name==="notes.search_omnisearch"){
    const issue=integerBound("limit",args.limit,1,50) || integerBound("offset",args.offset,0,49);
    if(issue)return issue;
  }
  if((name==="notes.search_rest"||name==="notes.search_omnisearch") && typeof args.query==="string"){
    if(!args.query.isWellFormed() || encodeURIComponent(args.query).length>15000)
      return invalidField("query","must be valid Unicode and fit in 15000 URL-encoded bytes. Use a shorter phrase.");
  }
  return null;
}

// Avoid double-encoding path escapes and converting query delimiters.
export function encodeProviderArgs(name,args) {
  const field=name==="fetch.jina"?"url":name==="feed.rsshub"?"route":null;
  const raw=field && args[field];
  if(typeof raw!=="string" || !/[^\x00-\x7f]/.test(raw) || !raw.isWellFormed())return args;
  if(field==="url") {
    try { return {...args,url:new URL(raw).href}; } catch { return args; }
  }
  return {...args,route:raw.replace(/[^\x00-\x7f]+/gu,s=>encodeURIComponent(s))};
}
export function causeLine(value){
  const text=String(value).replace(/[\p{Cc}\u2028\u2029]+/gu," ").trim();
  const points=Array.from(text);
  const excerpt=points.length<=1500?text:points.slice(0,850).join("")+" … "+points.slice(-630).join("");
  return excerpt;
}
export function providerError(name,msg){
  if((name==="notes.search_rest"||name==="notes.search_omnisearch") && /(?:HTTP\S* |error:\s*)431\b/i.test(msg))
    return {ok:false,error_code:"REQUEST_TOO_LARGE",http_status:431,field:"query",message:"HTTP 431. Shorten the URL-encoded query or request headers."};
  return null;
}
export function resultTrace(result) {
  const t=result?._meta?.["joons/trace"];
  if(!t || !["ok","error","denied","approval_pending"].includes(t.outcome))return null;
  const valid=fileErrorTrace({...t,outcome:"error"});
  return valid?{...valid,outcome:t.outcome}:null;
}


// Only promote a native non-zero exit to a normal result with affirmative
// program evidence. A permission warning or an incomplete scan wins.
export function cleanDuplicateScan(name,d,failed) {
  return name==="files.dupes" && !failed && d.exit_code===11 &&
    /^(?:windows_)?czkawka_cli(?:\.exe)?$/i.test(d.program||"") &&
    !d.error && !d.error_code && !d.reason_code && !d.source_error_code && d.ok!==false &&
    !d.partial && !d.timed_out && d.truncated===false && !String(d.stderr||"").trim() &&
    (/^\s*Not found any duplicates\.?\s*$/i.test(d.stdout) || /\bFound\s+[1-9]\d*\s+duplicat(?:ed|e)\s+files?\b/i.test(d.stdout)) &&
    !/WARNING|Cannot open dir|Permission denied|CRITICAL ERROR|Results of searching \[\]/i.test(d.stdout);
}
function loggedStatus(stderr) {
  const hits=[...stderr.matchAll(/\bFetched \(([1-5]\d\d)\)\s+<(?:GET|POST|HEAD)\s+/g)];
  return hits.length?Number(hits.at(-1)[1]):null;
}
function asObject(text) {
  if(typeof text==="object")return text;
  if(typeof text!=="string" || text.length>2097152)return null;
  try{return JSON.parse(text);}catch{return null;}
}
function warning(d,notice) {
  return d.warning && typeof d.warning==="string" ?
    (d.warning.includes(notice)?d.warning:d.warning+" "+notice):notice;
}
function rowEngines(d) {
  const names=[];
  const raw=asObject(d.raw_body);
  for(const [source,rows] of [[true,asArray(d.engine_status?.engines)],[false,asArray(raw?.results)]])for(const row of rows){
    if(row?.count===0 || row?.result_count===0)continue;
    for(const engine of [row?.engine,source?row?.name:null,...asArray(row?.engines)]){
      if(typeof engine==="string" && engine.trim() && engine.length<=96 && !/[\p{Cc}]/u.test(engine))names.push(engine.trim().toLowerCase());
    }
  }
  return [...new Set(names)];
}
export function providerResult(name,args,result) {
  const d=result?.structuredContent ?? firstJSON(result);
  if(!d || typeof d!=="object" || Array.isArray(d))return result;
  const extra={};
  let failed=Boolean(result.isError || d.ok===false);
  const trace=resultTrace(result);
  if(trace && failed)extra.joons_trace=trace;
  const stdout=typeof d.stdout==="string"?d.stdout:"";
  const stderr=typeof d.stderr==="string"?d.stderr:"";
  const fail=(code,message,fields={})=>{
    failed=true;
    Object.assign(extra,{ok:false,error_code:code,reason_code:code,message,
      display_error:code+": "+causeLine(message),...fields});
    if(d.status==="ok")extra.status="error";
    if(trace)extra.joons_trace=trace;
  };
  if(reasonOf(d)==="NON_ZERO_EXIT" && (!nonblank(d.message) || d.message.trim()==="NON_ZERO_EXIT")){
    for(const stream of [d.stderr,d.stdout]){
      const error=asObject(stream)?.error;
      if(nonblank(error)){
        fail("NON_ZERO_EXIT",causeLine(error));
        break;
      }
    }
  }
  if(name.startsWith("phone.") && d.adb_server && Number.isInteger(d.exit_code) && d.exit_code!==0 &&
     !d.timed_out && (!reasonOf(d)||["NON_ZERO_EXIT","TOOL_ERROR"].includes(reasonOf(d))) &&
     (!d.message || /^(?:NON_ZERO_EXIT|TOOL_ERROR)$|^\s*\* daemon (?:not running|started successfully)/i.test(d.message))) {
    const cause=stderr.split(/\r?\n/).map(x=>x.trim()).find(x=>x && !/^\* daemon (?:not running|started successfully)/i.test(x));
    if(cause)fail(reasonOf(d)||"NON_ZERO_EXIT",causeLine(cause));
  }
  if(name==="developer.promptfoo" && (failed||d.exit_code>0) && !stderr.trim() && !stdout.trim() &&
    d.program==="npx" && Number.isInteger(d.exit_code) && d.exit_code>0 &&
    (!reasonOf(d) || ["NON_ZERO_EXIT","TOOL_ERROR"].includes(reasonOf(d))) &&
    (!d.message||/^(TOOL_ERROR|NON_ZERO_EXIT)$/.test(d.message)) && !d.error && !d.timed_out) {
    fail("NON_ZERO_EXIT","npx exited with code "+d.exit_code+" while starting promptfoo and supplied no diagnostics. Check the Node.js version and package availability on the target.");
  }
  if(name==="exec.which" && !failed && Array.isArray(d.matches) && d.matches.every(v=>typeof v==="string")){
    const windows=windowsPC(d.executed_on??args?.target_pc);
    const seen=new Set();
    const unique=d.matches.filter(p=>{
      const key=windows?p.replaceAll("/","\\").toLowerCase():p;
      if(seen.has(key))return false;
      seen.add(key); return true;
    });
    if(unique.length!==d.matches.length)extra.matches=unique;
  }
  if(searxTool(name) && !failed && !d.error_code && !d.reason_code && typeof args?.engines==="string"){
    const requested=args.engines.split(",").map(s=>s.trim().toLowerCase()).filter(Boolean);
    const additional=rowEngines(d).filter(v=>!requested.includes(v));
    if(requested.length && additional.length && d.result_count!==0){
      extra.additional_engines=additional;
      extra.warning=warning(d,"Results include other engines. Categories may expand the engine selection. Omit categories to restrict sources.");
    }
  }
  if(name==="search.one_search" && (d.error_code==="NO_RESULTS" || d.reason_code==="NO_RESULTS" ||
     (failed && asObject(stdout)?.error_code==="NO_RESULTS"))){
    fail("NO_RESULTS",d.message || "No results were returned.",{empty:true});
  }
  if(name==="notes.search_cli" && !failed && !d.timed_out && d.exit_code===0 &&
     typeof d.stdout==="string" && !stdout.trim() && !stderr.trim() && !Array.isArray(d.results)) {
    fail("EMPTY_OUTPUT","The Obsidian CLI returned no output. A zero-match result is unconfirmed.");
  }
  if(name==="browser.lightpanda" && !failed && args?.args?.includes("fetch")){
    const page=asObject(stdout);
    if(page?.http_status===0 || d.http_status===0)
      fail("LOAD_INCOMPLETE","No HTTP response arrived before the wait ended. Check --wait-ms and the load condition.",{http_status:0,partial:true});
    else if(args.args.some(t=>typeof t==="string" && /^--dump(?:=|$)/.test(t)) &&
      !args.args.includes("--json") && !args.args.includes("--help") &&
      d.exit_code===0 && typeof d.stdout==="string" && !d.truncated &&
      /^\s*(?:<!doctype html>\s*)?(?:<html>\s*(?:<head>\s*<\/head>\s*)?(?:<body>\s*<\/body>\s*)?<\/html>)?\s*$/i.test(stdout))
      fail("LOAD_INCOMPLETE","Lightpanda returned no page content. Check --wait-ms and the load condition.",{empty:true,partial:true});
  }
  if(name==="browser.playwright_headless" && args?.args?.[0]==="help" && args?.args?.length>1 &&
     (failed || d.exit_code>0) && /^\s*Usage:\s*(?:npx\s+)?playwright\b/im.test(stderr)){
    const sub=args.args[1];
    const label=/^[\p{L}\p{N}_-]{1,64}$/u.test(sub)?" '"+sub+"'":" at args[1]";
    fail("INVALID_ARGUMENTS","Unknown or unsupported Playwright help topic"+label+". Consult --help.",{field:"args[1]"});
  }
  if(name==="browser.playwright_mcp" && (failed || d.exit_code>0)){
    const error=stderr.split(/\r?\n/).find(x=>/^\s*(?:\w*Error):\s+\S/.test(x));
    if(error && (!d.message || /^node:|^\s*at /.test(d.message)))fail(reasonOf(d)||"NON_ZERO_EXIT",causeLine(error));
  }
  if(/^files\.(list|find|du|dupes|diff|search|read|tree)$/.test(name)){
    // Match diagnostics only. User files may contain identical phrases.
    const permission=/permission denied|did not have permissions\b|access (?:is )?denied|\bos error (?:5|13)\b|액세스가 거부/i;
    const dupWarning=name==="files.dupes" && /\b(?:Cannot open dir|Cannot read dir|WARNING)[^\n]*?(?:permission denied|os error 13|access denied)/i.test(stdout);
    if(permission.test(stderr) || dupWarning){
      fail("PERMISSION_DENIED","The filesystem denied access during this operation. Some entries may be missing.",{partial:Boolean(stdout.trim())});
    } else if(cleanDuplicateScan(name,d,failed))Object.assign(extra,{ok:true,duplicates_found:!/^\s*Not found any duplicates\.?\s*$/i.test(stdout)});
    else if(name==="files.dupes" && d.exit_code===11 && !failed){
      fail(d.error_code||"SCAN_INCOMPLETE","The duplicate scan did not confirm a complete result. Check its warnings.",{partial:true});
    }
  }
  if(name==="fetch.scrapling"){
    const status=d.http_status||loggedStatus(stderr);
    const empty=/^\s*(?:<!doctype html>\s*)?(?:<html>\s*(?:<head>\s*<\/head>\s*)?(?:<body>\s*<\/body>\s*)?<\/html>)?\s*$/i.test(stdout);
    if(status)extra.http_status=status;
    if(status>=400)fail("UPSTREAM_HTTP_ERROR","Scrapling received HTTP "+status+".",{empty});
    else if(!failed && (status===204 || (status && empty && typeof d.stdout==="string")))
      fail("EMPTY_OUTPUT","Scrapling received HTTP "+status+" without page content.",{empty:true});
  }
  if(name==="fetch.trafilatura" && (failed || d.exit_code>0)){
    if(/(?:without the|no module named|missing)\s+['"]?idna\b/i.test(stderr))
      fail("MISSING_DEPENDENCY","Trafilatura requires the idna module for this internationalized host.");
    else if(/\bNameResolutionError\b|failed to resolve|name or service not known|temporary failure in name resolution/i.test(stderr))
      fail("DNS_FAILED","DNS could not resolve the requested host. Check the hostname and the network on this target.");
    else if(d.empty===true && !stdout.trim() && (d.exit_code===126 || d.exit_code===0 && reasonOf(d)==="EMPTY_OUTPUT")){
      const status=d.http_status||Number(/(?:not a 200 response:\s*|HTTP(?: error)?\s+|status(?: code)?:?\s+)([45]\d\d)\b/i.exec(stderr)?.[1]);
      if(status>=400)fail("UPSTREAM_HTTP_ERROR","Trafilatura received HTTP "+status+".",{http_status:status});
      else if(/\btoo many redirects\b/i.test(stderr))
        fail("TOO_MANY_REDIRECTS","Trafilatura reached its redirect limit.");
      else if(/\bnot valid HTML\b/i.test(stderr))
        fail("INVALID_CONTENT","Trafilatura received content it could not parse as HTML.");
      else if((/No result for URL/i.test(stderr)||reasonOf(d)==="EMPTY_OUTPUT") &&
              !/connection (?:failed|refused)|timeout|timed out|permission denied|failed to resolve/i.test(stderr))
        fail("EMPTY_OUTPUT","Trafilatura returned no extracted content. The upstream status was not reported.",{empty:true});
    }
  }
  if(name==="feed.rsshub" && failed && d.error_code==="INVALID_FEED"){
    const fields={};
    if(typeof d.raw_body==="string" && Buffer.byteLength(d.raw_body)>1500){
      fields.raw_body=Array.from(d.raw_body.slice(0,1504)).slice(0,360).join("");
      fields.raw_body_truncated=true;
      fields.raw_body_bytes=Buffer.byteLength(d.raw_body);
    }
    fail("INVALID_FEED","RSSHub returned "+(d.http_status?"HTTP "+d.http_status+" but ":"")+"no valid feed. Choose a feed route, not the homepage.",fields);
  }
  if(!Object.keys(extra).length)return result;
  const data={...d,...extra};
  return {...result,isError:failed,structuredContent:data,content:withMirror(result,d,data)};
}

// Keep the provider's evidence in the original order. Indices are zero-based.
export function searchFeedback(name,args,result) {
  if (name === "exec.run") return commandFeedback(result);
  if (["search.crossref","search.guide","fetch.jina"].includes(name)) return paperFeedback(name,args,result);
  if(!["fetch.extract","search.web","search.one_search","search.searxng_global","search.searxng_cn"].includes(name))return result;
  let d=result?.structuredContent ?? firstJSON(result);
  if (!d || typeof d!=="object" || Array.isArray(d)) return result;
  const originalData=d;
  function update(extra,failed=false){
    const data={...d,...Object.fromEntries(Object.entries(extra).filter(([,v])=>v!==undefined))};
    if(failed)data.ok=false;
    const out={...result,content:withMirror(result,originalData,data)};
    if(result.structuredContent||failed)out.structuredContent=data;
    if(failed)out.isError=true;
    return out;
  }
  if(["search.web","search.searxng_global","search.searxng_cn"].includes(name)){
    let raw;
    try{raw=JSON.parse(d.raw_body);}catch{}
    const failures=raw?.unresponsive_engines;
    const failure=Array.isArray(failures)&&failures.find(x=>Array.isArray(x)&&x[0]==="google");
    if(failure){
      const cause=String(failure[1]??"");
      const google_status=/too many requests|rate limit|\b429\b/i.test(cause)?"RATE_LIMITED":
        /access denied|captcha|\b403\b/i.test(cause)?"ACCESS_RESTRICTED":"ENGINE_UNAVAILABLE";
      const extra={google_status,google_suspended:/^suspended/i.test(cause)};
      const pinned=String(args?.engines??"").trim().toLowerCase()==="google";
      if(pinned && d.ok===false && raw.results?.length===0 && !d.has_answers){
        return update({...extra,requested_engine:"google",upstream_error_code:d.error_code,
          reason_code:google_status,error_code:google_status,display_error:"Google — "+google_status,
          restriction_stage:google_status==="ENGINE_UNAVAILABLE"?undefined:"SEARCH"},true);
      }
      if(name!=="search.web"||!d.ok)return update(extra);
      d={...d,...extra};
    }
  }
  if(name==="fetch.extract"){
    if(d.ok!==false||!Array.isArray(d.attempts))return result;
    const network_failures=d.attempts.filter(a=>["TLS","TIMEOUT","BUDGET_EXHAUSTED","BUDGET_REST","CIRCUIT_OPEN"].includes(a?.error_code))
      .map(a=>({host:a.requested_host,engine:a.engine,elapsed_ms:a.elapsed_ms,code:a.error_code,
        deadline_s:a.deadline_s,phase:phaseOf(a)??(a.error_code==="TLS"?"TLS_HANDSHAKE":a.error_code==="TIMEOUT"?"DEADLINE_PHASE_UNKNOWN":a.error_code==="BUDGET_EXHAUSTED"?"NOT_STARTED":"PACING_LIMIT")}));
    if(!network_failures.length)return result;
    const tls=asArray(d.http_trace).find(t=>t?.tls==="FAILED"&&validCode(t.code));
    const reason=reasonOf(d)??network_failures.at(-1).code;
    return update({reason_code:reason,network_failures,tls_detail:tls?.code??network_failures.find(x=>x.code==="TLS")?.phase??null,
      display_error:reason+(tls?": "+tls.code:"")+ " — "+network_failures.map(x=>x.host+" "+x.code+" "+x.phase+" "+x.elapsed_ms+"ms").join(", ")},true);
  }
  if(name==="search.one_search" && d.stdout){
    let a;
    try{a=JSON.parse(d.stdout);}catch{return result;}
    if(validCode(a?.error_code) && (d.ok===false || a.ok===false))return update({error_code:a.error_code,reason_code:a.error_code,
      ...(a.error_code==="NO_RESULTS"?{empty:true}:{}),fallback_errors:a.fallback_errors,display_error:a.error_code+" ("+a.engine+")",requested_engine:a.engine,retry_after_ms:a.retry_after_ms,upstream_skipped:a.upstream_skipped===true},true);
    if(a?.ok===true && Array.isArray(a.results) && a.provider==="searxng-"+a.engine &&
       (a.engine==="google" || (a.requested_engine==="google" && a.fallback_used===true &&
         ["yahoo","bing"].includes(a.engine)))){
      return update({...siteRanking(args?.query,a.results),requested_engine:"google",actual_engine:a.engine,provider:a.provider,
        fallback_used:a.fallback_used===true,fallback_reason:a.fallback_reason,link_restriction:a.link_restriction,
        restriction_stage:a.restriction_stage==="REDIRECT"||a.link_restriction?"REDIRECT":(["ACCESS_RESTRICTED","RATE_LIMITED","HTTP_403","HTTP_429"].includes(a.fallback_reason??a.refresh_error)?"SEARCH":undefined),
        fallback_errors:a.fallback_errors,upstream_skipped:a.upstream_skipped===true,
        links_rechecked:a.links_rechecked===true,result_count:a.results.length,
        partial:a.partial,stale:a.stale===true,fetched_at:a.fetched_at,refresh_error:a.refresh_error,retry_after_ms:a.retry_after_ms,cached:a.cached===true,cache_age_ms:a.cache_age_ms??0,link_check_limit:a.link_check_limit??0,unresolved_count:a.unresolved_count,results:a.results,
        destination_urls:a.results.map(row=>destination(row?.url)?.href??null)});
    }
    if(a?.provider!=="one-search-mcp"||typeof a.results!=="string")return result;
    const urls=[...a.results.matchAll(/^URL:\s*(https?:\/\/\S+)/gm)].map(m=>destination(m[1])?.href??null);
    return update({requested_engine:a.engine,result_count:urls.length,destination_urls:urls});
  }

  if (name==="search.one_search" && d.ok===false && d.binary==="one-search-mcp" &&
      /os error 2\)/.test(d.error??"")) {
    return formatFailure(update({reason_code:"EXECUTABLE_NOT_FOUND",error_code:"EXECUTABLE_NOT_FOUND",
      message:"EXECUTABLE_NOT_FOUND: one-search-mcp. Check ONE_SEARCH_BIN and PATH."},true));
  }
  if (name!=="search.web" || !d.ok || !args?.query) return result;
  let rows;
  try{rows=JSON.parse(d.raw_body).results;}catch{return result;}
  if(!Array.isArray(rows))return result;
  const destination_urls=rows.map(row=>destination(row?.url)?.href??null);
  for(const item of asArray(d.link_recovery?.links)){
    const index=item?.index;
    if(!Number.isInteger(index)||rows[index]?.engine!=="google"||destination_urls[index])continue;
    destination_urls[index]=destination(item.url)?.href??null;
  }
  // Preserve every upstream position and resolved link as evidence. A
  // site match alone must not re-promote a conflicting repository title.
  const conflicts=new Set(asArray(d.source_checks?.github_title_conflicts)
    .filter(i=>Number.isInteger(i)&&i>=0&&i<rows.length));
  const resolved=rows.map((row,index)=>({...row,url:conflicts.has(index)?null:destination_urls[index]}));
  // Indices address visible rows. Original ranks address the selected
  // upstream page. Ignore the whole map if any offset is inconsistent.
  const map=d.result_quality?.original_indices;
  const valid=Array.isArray(map) && map.length===rows.length &&
    Number.isSafeInteger(d.upstream_result_count) && d.upstream_result_count>=rows.length &&
    map.every((pos,i)=>Number.isSafeInteger(pos) && pos>=0 &&
      pos<d.upstream_result_count && (i===0||map[i-1]<pos));
  const rank=i=>(valid?map[i]:i)+1;
  const ranking=siteRanking(args.query,resolved,d.lexical_match?.indices,rank);
  const data={...ranking,destination_urls,...koreanCourt(args.query,resolved,ranking,rank)};
  if(d.domestic_retry?.engine==="naver" && d.domestic_retry.status==="MATCHED"){
    const verified=[];
    for(const row of asArray(d.domestic_retry.results)){
      const url=destination(row?.url);
      if(row?.engine!=="naver"||url?.protocol!=="https:"||!matchesSite(url,ranking.site_matches?.domain))continue;
      verified.push({engine:"naver",url:url.href,hostname:url.hostname,title:row.title,keyword_hits:row.keyword_hits});
    }
    if(verified.length){
      data.recommended_results=verified.slice(0,5);
      data.recommendation_source="naver";
      if(data.korean_relevance)data.korean_relevance={...data.korean_relevance,status:"DOMESTIC_MATCH",hint:"국내 재검색 결과입니다. 법적 사실은 법원 공고 원문에서 확인하세요."};
    }
  }
  if(Array.isArray(d.lexical_match?.top_matches)){
    data.lexical_match={...d.lexical_match,top_matches:d.lexical_match.top_matches
      .filter(m=>!conflicts.has(m?.index)).map(m=>
      m && typeof m==="object" && !Array.isArray(m)
        ? {...m,url:Number.isInteger(m.index)?destination_urls[m.index]??null:null} : m)};
  }
  return update(data);
}

function matchesSite(url, site) {
  const host=url.hostname.toLowerCase().replace(/\.$/,"");
  return !site || host===site || host.endsWith("."+site);
}

function siteRanking(query,rows,indices,rank=i=>i+1){
  const domains=[...String(query).matchAll(/(?:^|\s)site:([a-z0-9.-]+)(?=\s|$)/gi)];
  if(domains.length!==1)return {};
  const host=domains[0][1].toLowerCase().replace(/\.$/,"");
  if(!/^(?:[a-z0-9-]+\.)+[a-z]{2,}$/.test(host))return {};
  const order=new Set(asArray(indices).filter(i=>Number.isInteger(i)&&i>=0&&i<rows.length));
  for(const index of rows.keys())order.add(index);
  const top=[],seen=new Set();
  for(const index of order){
    try{
      const url=destination(rows[index]?.url);if(!url||!matchesSite(url,host))continue;
      const h=url.hostname.toLowerCase().replace(/\.$/,"");
      if(seen.has(url.href))continue;
      seen.add(url.href);
      top.push({index,original_rank:rank(index),url:url.href,hostname:h,title:String(rows[index].title??"").slice(0,150)});
    }catch{continue;}
  }
  const primary=r=>r.hostname===host||r.hostname==="www."+host;
  top.sort((a,b)=>Number(primary(b))-Number(primary(a)));
  top.splice(5);
  return {recommended_results:top,site_matches:{domain:host,match_basis:"hostname",
    original_order_preserved:true,top_matches:top,status:top.length?'MATCHED':'NO_VERIFIED_URL'}};
}

function phaseOf({error_code:code,transport_stage:stage}){
  if(code==="TLS" && /^TLS_(EXPIRED|NOT_YET_VALID|HOSTNAME|TRUST|PROTOCOL)$/.test(stage))return stage;
  if(code==="TIMEOUT" && /^(CONNECT_TIMEOUT|HEADERS_TIMEOUT|BODY_TIMEOUT|DNS|REMOTE_STATUS|WORKER_START|EGRESS_CHECK|FETCH_WORKER|EXTRACT_WORKER|CONNECT|CONNECTED|WAIT_HEADERS|READ_BODY|BODY_RECEIVED)$/.test(stage))return stage;
}

// Preserve provider indices. A matched excerpt is not evidence of a legal event.
function koreanCourt(query,rows,ranking,rank){
  const q=String(query).normalize('NFC');
  const court=q.match(/[가-힣]{2,}(?:법원|지원)(?=\s|$)/u)?.[0];
  if(!court||!/(회생|법원|파산|경매|매각)/u.test(q))return {};
  const entity=q.match(/["“]([^"”]{2,80})["”]/u)?.[1];
  const compact=s=>s.normalize('NFC').replace(/주식회사|㈜|\(주\)|\s/g,'').toLowerCase();
  const name=entity&&compact(entity);
  const terms=[...new Set(q.match(/파산|매각|경매|공고|회생절차|회생계획|입찰/g)??[])];
  const matches=[],seen=new Set();
  for(const [index,row] of rows.entries()){
    const url=destination(row.url);if(!url||seen.has(url.href))continue;
    const h=url.hostname.toLowerCase(),site=ranking.site_matches?.domain;
    if(!matchesSite(url,site))continue;
    const body=compact(String(row.title??'')+' '+String(row.content??row.snippet??''));
    const institution=body.includes(court),company=!!name&&body.includes(name);
    const hits=terms.filter(t=>body.includes(t)).length;
    if(!institution&&!company)continue;
    seen.add(url.href);
    matches.push({index,original_rank:rank(index),url:url.href,hostname:h,title:String(row.title??'').slice(0,150),
      court_match:institution,entity_match:company,keyword_hits:hits,score:8*Number(institution)+8*Number(company)+hits});
  }
  matches.sort((a,b)=>b.score-a.score);
  const exact=matches.some(m=>m.court_match&&(!name||m.entity_match)&&(!terms.length||m.keyword_hits));
  return {recommended_results:matches.slice(0,5),korean_relevance:{
    original_order_preserved:true,match_basis:'title_and_snippet',status:exact?'MATCHED':'RECHECK',
    ...(exact?{}:{hint:'법인명·관할기관·핵심어 일치 근거가 부족합니다. 국내 검색 엔진과 법원 공고에서 재확인하세요.'})}};
}
