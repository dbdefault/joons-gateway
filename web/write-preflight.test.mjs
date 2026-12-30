import test from "node:test";
import assert from "node:assert/strict";
import {spawnSync} from "node:child_process";
import {fileURLToPath} from "node:url";
import {checkWriteBody} from "./write-preflight.mjs";

const cli=fileURLToPath(new URL("./write-preflight.mjs",import.meta.url));
const bytes=s=>Buffer.byteLength(s);
const wire=(name,args)=>JSON.stringify({jsonrpc:"2.0",id:12,method:"tools/call",params:{name,arguments:args}});
const notes=(content,mode="create")=>({target_pc:"fixture-host",vault:"private-name",path:"draft.md",mode,content});
const file=(content,mode="create")=>({path:"/temp/secret.csv",mode,content});
const cliRun=(input,...args)=>spawnSync(process.execPath,[cli,...args],{input,encoding:"utf8"});
const ver="sha256:"+"c".repeat(64);

function confirm(body,content,limit) {
  const check=checkWriteBody(body,limit);
  assert.equal(check.fits,false);
  assert.equal(check.action,"SPLIT_AND_RECHECK");
  assert.equal(check.truncated,false);
  assert.equal(check.request_bytes,bytes(body));
  assert.equal(check.content_bytes,bytes(content));
  assert.equal(check.part_count,check.parts.length);
  assert.ok(check.parts.length>=2);
  const original=Buffer.from(content);
  let at=0;
  for (const part of check.parts) {
    assert.equal(part.start_byte,at);
    assert.ok(part.end_byte>at && part.end_byte-at<=65536);
    const fragment=original.subarray(at,part.end_byte);
    const text=new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(fragment);
    assert.equal(bytes(text),fragment.length);
    const message=JSON.parse(body);
    const envelope=message.params.arguments;
    const args=envelope.arguments??envelope;
    assert.equal(part.mode,at===0?args.mode:"append");
    args.content=text;
    args.mode=part.mode;
    if(part.mode==="append")args.expected_version=ver;
    assert.equal(bytes(JSON.stringify(message)),part.request_bytes);
    assert.ok(part.request_bytes<=limit);
    at=part.end_byte;
  }
  assert.equal(at,original.length);
  return check;
}

test("measures the actual wire bytes, including whitespace, independently of UTF-8 content",()=>{
  const text="한글🧭\n\"\\",body=wire("notes.write",notes(text))+"\r\n";
  const exact=checkWriteBody(body,bytes(body));
  assert.equal(exact.fits,true);
  assert.equal(exact.request_bytes,bytes(body));
  assert.equal(exact.content_bytes,bytes(text));
  assert.equal(checkWriteBody(body,bytes(body)-1).action,"COMPACT_AND_RECHECK");
  assert.equal(checkWriteBody(wire("files.write",file("x".repeat(1048576)))).fits,true);
  const extra="x".repeat(1048577);
  confirm(wire("files.write",file(extra)),extra,2097152);
});

test("the full JSON cap applies even to short, heavily escaped content",()=>{
  const raw=wire("notes.write",notes("\0".repeat(300000)));
  const exact=raw+" ".repeat(2097152-bytes(raw));
  assert.equal(checkWriteBody(exact).fits,true);
  assert.equal(checkWriteBody(exact+" ").action,"COMPACT_AND_RECHECK");
  const escaped="\0".repeat(360000);
  confirm(wire("notes.write",notes(escaped)),escaped,2097152);
});

test("plans the 71,497-byte grouped Markdown call without leaking the arguments",()=>{
  const unit="문서🙂\n";
  const content=unit.repeat(Math.floor(71497/bytes(unit)))+"!".repeat(71497%bytes(unit));
  const body=wire("joons_obsidian",{tool:"notes.write",arguments:notes(content)});
  assert.equal(checkWriteBody(body).fits,true);
  const plan=confirm(body,content,65536);
  assert.doesNotMatch(JSON.stringify(plan),/문서|fixture-host|private-name|draft\.md/);
  assert.match(plan.guidance,/written_bytes_verified/);
});

test("reserves the next version field for a 91,520-byte CSV inside menu.call",()=>{
  const text="한글,🙂\n".repeat(7626)+"12345678";
  assert.equal(bytes(text),91520);
  const body=wire("menu.call",{name:"files.write",arguments:file(text)});
  const plan=confirm(body,text,65536);
  assert.match(plan.guidance,/expected_version/);
  assert.doesNotMatch(JSON.stringify(plan),/secret\.csv|sha256:[0-9a-f]{64}/);
});

test("unbroken code points, original append mode and JSON escapes survive every compact boundary",()=>{
  const text=("가\\\t\b\f\n\r\u0000\u001f\"🙂\uFEFF").repeat(480);
  const body=wire("joons_files",{tool:"files_write",arguments:{...file(text,"append"),expected_version:ver}});
  const plan=confirm(body,text,523);
  assert.equal(plan.parts[0].mode,"append");
  assert.doesNotMatch(JSON.stringify(plan),/secret\.csv|cccccccc/);
});

test("an insufficient envelope capacity does not produce a partial plan",()=>{
  const body=wire("files.write",file("A".repeat(200)));
  const maximum=bytes(wire("files.write",file("")))+4;
  const plan=checkWriteBody(body,maximum);
  assert.equal(plan.action,"NO_ROOM");
  assert.equal(plan.parts,undefined);
  const point=checkWriteBody(wire("notes.write",notes("🌏")),bytes(wire("notes.write",notes("")))+3);
  assert.equal(point.action,"NO_ROOM");
});

test("wiki is create-only and never gets an append plan",()=>{
  const body=wire("joons_obsidian",{tool:"wiki.write",arguments:{path:"a.md",vault:"/tmp/w",content:"z".repeat(65536)}});
  assert.equal(checkWriteBody(body).fits,true);
  const plan=checkWriteBody(body,65536);
  assert.equal(plan.action,"REDUCE_PAGE");
  assert.equal(plan.parts,undefined);
});

test("malformed or unsupported input, invalid Unicode and excessive limits fail privately",()=>{
  const good=wire("notes.write",notes(""));
  for(const raw of ["{", "null", "[]", wire("files.read",file("hidden")),wire("notes.write",notes("\ud800")),
      wire("joons_files",{tool:"notes.write",arguments:notes("hidden")}),wire("notes.write",notes("hidden","delete")),
      wire("files.write",{...file("hidden"),expected_version:ver}),wire("files.write",{...file("hidden","append"),expected_version:"wrong"}),
      JSON.stringify({...JSON.parse(good),method:"tools/list"})]) {
    const out=checkWriteBody(raw);
    assert.equal(out.fits,false);
    assert.equal(out.action,"CHECK_INPUT");
    assert.doesNotMatch(JSON.stringify(out),/hidden|wrong|private-name|secret\.csv|draft\.md/);
  }
  for(const limit of [0,-1,4.5,2097153,NaN,"65536"])assert.equal(checkWriteBody(good,limit).action,"CHECK_INPUT");
});

test("CLI accepts raw stdin only, returns distinct exit codes and never echoes content on error",()=>{
  const raw=wire("notes.write",notes("hidden".repeat(12000)));
  const good=cliRun(raw);
  assert.equal(good.status,0);
  const high=cliRun(raw,"65536");
  assert.equal(high.status,1);
  assert.equal(JSON.parse(high.stdout).request_bytes,bytes(raw));
  assert.doesNotMatch(high.stdout,/draft\.md|fixture-host|private-name|hidden/);
  for(const r of [cliRun('{"hidden":'),cliRun(Buffer.from([0xff,0xfe])),cliRun(raw,"0"),cliRun(raw,"1","2")]){
    assert.equal(r.status,2);
    assert.equal(r.stderr,"");
    assert.equal(JSON.parse(r.stdout).action,"CHECK_INPUT");
    assert.doesNotMatch(r.stdout,/hidden|draft\.md|fixture-host/);
  }
});

test("never shows a short proxy a plan that exceeds its own limit or the preview bound",()=>{
  const empty=wire("notes.write",{...notes("","append"),expected_version:ver});
  const content="한".repeat(333);
  const plan=checkWriteBody(wire("notes.write",notes(content,"append")),bytes(empty)+3);
  assert.equal(plan.part_count,333);
  assert.equal(plan.parts.length,256);
  assert.equal(plan.truncated,true);
  assert.ok(plan.parts.every(p=>p.request_bytes===bytes(empty)+3));
  assert.match(plan.guidance,/recheck/i);
});

test("plans respect exact escaped byte counts under different request identifiers",()=>{
  const text="\"\\A하🔗\t\u0001\n".repeat(450);
  for (const id of [1,"id-요청-🙂","a".repeat(48)]) {
    const raw=JSON.stringify({jsonrpc:"2.0",id,method:"tools/call",
      params:{name:"notes.write",arguments:notes(text),_meta:{trace:"fixture-identifier"}}});
    // Even an empty guarded append takes 321 to 370 bytes in these envelopes.
    const next=JSON.parse(raw);
    Object.assign(next.params.arguments,{mode:"append",content:"",expected_version:ver});
    const overhead=bytes(JSON.stringify(next));
    assert.ok(overhead>320 && overhead<=370);
    for (const limit of [320,overhead]) assert.equal(checkWriteBody(raw,limit).action,"NO_ROOM");
    for (const limit of [410,440,1024,4096]) confirm(raw,text,limit);
  }
});

test("append-only and unavailable inputs do not infer a new create or carry stale versions",()=>{
  const plan=checkWriteBody(wire("files.write",file("y".repeat(512),"append")),320);
  assert.ok(plan.parts.length>1 && plan.parts.every(p=>p.mode==="append"));
  assert.match(plan.guidance,/latest/);
  assert.doesNotMatch(plan.guidance,/^Create/);
  const unknown=wire("joons_gateway",{tool:"files_write",arguments:file("private phrase")});
  assert.deepEqual(checkWriteBody(unknown),{fits:false,action:"CHECK_INPUT"});
});

test("conditional note chunks reserve the whole version field without exposing it",()=>{
  const content="가🙂".repeat(128);
  for(const initial of [undefined,ver]){
    const args={...notes(content,"append"),expected_version:initial};
    const body=wire("joons_obsidian",{tool:"notes_write",arguments:args});
    const plan=confirm(body,content,405);
    assert.match(plan.guidance,/expected_version/);
    assert.doesNotMatch(JSON.stringify(plan),/private-name|draft[.]md|sha256:[a-f0-9]{64}/);
  }
  assert.ok(checkWriteBody(wire("notes.write",{...notes("x","append"),expected_version:ver})).fits);
  for(const args of [{...notes("x"),expected_version:ver},
      {...notes("x","append"),expected_version:false},{...notes("x","append"),expected_version:ver+"z"}]){
    assert.equal(checkWriteBody(wire("notes.write",args)).action,"CHECK_INPUT");
  }
});
