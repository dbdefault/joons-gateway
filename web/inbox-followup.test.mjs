import test from "node:test";
import assert from "node:assert/strict";
import {resolve} from "node:path";
import {pathToFileURL} from "node:url";
import * as fb from "./feedback.mjs";
import {resolveCategoryCall} from "./chatgpt_categories.mjs";
const bridge=process.argv[2] && await import(pathToFileURL(resolve(process.argv[2])));
const wrapped=(d,isError=false)=>({isError,structuredContent:d,content:[{type:"text",text:JSON.stringify(d)}]});
const check=r=>{assert.deepEqual(JSON.parse(r.content[0].text),r.structuredContent);return r.structuredContent;};
const catalog=names=>({tools:names.map(name=>({name,description:"fixture",inputSchema:{type:"object",properties:{}}}))});
const guarded=(name,params)=>resolveCategoryCall("joons_search",{tool:name,arguments:params},catalog([name]),{[name]:false});

if(process.argv[3]==="fra"){
  test("the original Frankfurt adapter still routes listed tools to the local validator",()=>{
    const out=resolveCategoryCall("joons_search",{tool:"watch.changedetection",arguments:{path:"/v1"}},catalog(["watch.changedetection"]));
    assert.equal(out.kind,"call");assert.equal(out.name,"watch.changedetection");
  });
} else {
test("invalid service paths retain context before an unavailable executor",()=>{
  for(const name of ["watch.changedetection","cn.wechat"])for(const path of ["/api/v1/wa tch","//api/v1/watch","/../watch","/a/%2e./b","/x\\y","/a\nb","/a#b"]){
    const r=guarded(name,{path}).result;const data=check(r);
    assert.equal(data.reason_code,"INVALID_ARGUMENTS");assert.equal(data.field,"path");
    assert.equal(data.dispatched,false);assert.equal(data.available,false);assert.equal(r.isError,true);
  }
});
test("reject malformed RPC names without submitting a job",()=>{
  for(const method of [" aria2.getVersion ","aria2.getVersion\n","bogus.method",""]){
    const d=check(guarded("download.aria2",{method}).result);
    assert.equal(d.reason_code,"INVALID_ARGUMENTS");assert.equal(d.field,"method");assert.equal(d.dispatched,false);
  }
});
test("executor gate still wins for valid inputs and never leaks other tools",()=>{
  for(const [name,args] of [["watch.changedetection",{path:"/watch?from=https://example.org/"}],["cn.wechat",{path:"/v1"}],["download.aria2",{method:"aria2.getVersion"}],["download.aria2",{method:"system.listMethods"}]]){
    const r=guarded(name,args);const d=check(r.result);
    assert.equal(d.reason_code,"EXECUTOR_UNAVAILABLE");assert.equal(d.dispatched,false);
    const unknown=resolveCategoryCall("joons_search",{tool:name,arguments:args},{tools:[]},{[name]:false});
    assert.doesNotMatch(JSON.stringify(unknown),/EXECUTOR_UNAVAILABLE/);
  }
});
}
test("phone failure summary skips only the two startup notices",()=>{
  const cause="adb: no devices/emulators found";
  for(const message of ["* daemon not running; starting now at tcp:5037","NON_ZERO_EXIT",undefined]){
    const d={ok:false,error_code:"NON_ZERO_EXIT",program:"adb (tap)",message,exit_code:1,
      stderr:"* daemon not running; starting now at tcp:5037\r\n* daemon started successfully *\r\n"+cause+"\n",
      adb_server:{startup_report:"started"}};
    const r=fb.providerResult("phone.tap",{},wrapped(d,true));const out=check(r);
    assert.equal(r.isError,true);assert.equal(out.message,cause);assert.match(out.display_error,/no devices/);
    assert.equal(out.stderr,d.stderr);assert.equal(out.exit_code,1);assert.deepEqual(out.adb_server,d.adb_server);
  }
});
test("never change the outcome or erase a specific failure",()=>{
  const stderr="* daemon started successfully *\nerror: still offline";
  for(const [n,data] of [["phone.status",{ok:false,error_code:"TIMEOUT",exit_code:1,stderr,message:"timed out"}],
    ["phone.status",{ok:false,error_code:"NON_ZERO_EXIT",exit_code:1,stderr,message:"device is not authorized"}],
    ["phone.tap",{ok:true,exit_code:0,stderr}],["exec.run",{ok:false,exit_code:1,stderr}]]){
    const r=wrapped(data,!data.ok);assert.deepEqual(fb.providerResult(n,{},r),r);
  }
});
test("note registration comes only from the same target and not the original note arguments",async()=>{
  const args={target_pc:"JOONS-BRAIN",vault:"no-such-vault",content:"unrelated private data"};
  const calls=[];
  const forward=fn=>fn({callTool:async q=>{calls.push(q);return wrapped({names:["Docs","Test"],total:2,executed_on:"JOONS-BRAIN"});}});
  const base=wrapped({error_code:"VAULT_NOT_FOUND",message:"missing",ok:false},true);
  const got=await fb.vaultFeedback(forward,args,base);
  assert.equal(got.isError,true);const data=check(got);
  assert.deepEqual(data.registered_names,["Docs","Test"]);
  assert.equal(data.error_code,"VAULT_NOT_FOUND");assert.equal(data.message,"missing");
  assert.deepEqual(calls,[{name:"notes.vaults",arguments:{target_pc:"JOONS-BRAIN"}}]);
  assert.ok(!JSON.stringify(got).includes("unrelated private data"));
  const listing=check(await fb.vaultFeedback(forward,{target_pc:"JOONS-BRAIN"}));
  assert.deepEqual(listing.registered_names,{"JOONS-BRAIN":["Docs","Test"]});assert.equal(calls.length,2);
});
test("a failed or partial registration lookup never replaces the original failure",async()=>{
  const r=wrapped({ok:false,error_code:"VAULT_NOT_FOUND",message:"missing"},true);
  for(const action of [async()=>{throw Error("private detail")},async()=>wrapped({error_code:"NOT_CONFIGURED"},true),
      async()=>wrapped({names:["elsewhere"],executed_on:"JOONS-SOUL",total:1}),
      async()=>wrapped({names:["incomplete"],total:4,truncated:true})]){
    const out=await fb.vaultFeedback(action,{target_pc:"JOONS-BRAIN"},r);
    assert.equal(out.isError,true);assert.equal(check(out).message,"missing");
    assert.equal(out.structuredContent.registered_names,undefined);assert.match(out.structuredContent.hint,/notes.vaults/);
    assert.doesNotMatch(JSON.stringify(out),/private detail|elsewhere|incomplete/);
  }
});
if(bridge){
  test("three Apify menu entries and their aliases report the actual host code",()=>{
    const names=["search.apify","search.apify_result","search.apify_credits"];
    const out=bridge.withUnderscoreAliases(bridge.enrichCatalog(catalog([...names,"feed.rsshub"]))).tools;
    for(const n of names)for(const id of [n,n.replace(".","_")]){
      const t=out.find(x=>x.name===id);assert.ok(t,id);assert.match(t.description,/SEATTLE_ONLY/);assert.doesNotMatch(t.description,/NOT_CONFIGURED/);
    }
    assert.match(out.find(x=>x.name==="feed.rsshub").description,/NOT_CONFIGURED/);
  });
  test("BRAIN-only tools say to pass target_pc explicitly",()=>{
    const names=["notes.search_cli","notes.search_rest","hands.nexus","hands.windows_mcp"];
    const out=bridge.enrichCatalog(catalog(names)).tools;
    for(const name of names){
      const t=out.find(x=>x.name===name);assert.match(t.description,/target_pc=JOONS-BRAIN/);
      assert.match(t.description,/BRAIN only/);
    }
    assert.match(catalog("notes.search_cli").tools[0].description,/BRAIN only/);
  });
  test("missing mobile executables refer to a real tool and retain their own failure",()=>{
    for(const n of ["phone.artemis","phone.mobile_mcp"]){
      const r=bridge.toStructuredToolError(n,{target_pc:"JOONS-SEATTLE"},new Error("test fixture not on PATH"));
      const d=check(r);assert.equal(d.reason_code,"EXECUTABLE_NOT_FOUND");
      assert.ok(r.isError);assert.match(d.message,/exec.which/);assert.doesNotMatch(d.message,/phone\.programs/);assert.match(d.message,/not on PATH/);
    }
  });
}
