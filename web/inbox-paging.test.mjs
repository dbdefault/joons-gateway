import test from "node:test";
import assert from "node:assert/strict";
import {resolve} from "node:path";
import {pathToFileURL} from "node:url";
import {providerInput} from "./feedback.mjs";

const bridge=process.argv[2] && await import(pathToFileURL(resolve(process.argv[2])));
const problem=(name,args,schema)=>bridge ? bridge.validateToolInput(name,args,schema)?.structuredContent : providerInput(name,args);
const schema={properties:{limit:{type:"string"},offset:{type:"string"},query:{type:"string"}}};
const wrap=(data,isError=false)=>({structuredContent:data,isError,content:[{type:"text",text:JSON.stringify(data)}]});
const check=r=>{assert.deepEqual(JSON.parse(r.content[0].text),r.structuredContent);return r.structuredContent};

test("link: wrong prefix, absent suffix and empty segments are different failures",()=>{
  for (const prefix of ["bt","music","transfer","ui"]){
    const t="link."+prefix;
    const wrong=problem(t,{action:"other.status"});
    assert.equal(wrong.field,"action");
    assert.match(wrong.message,/start with/);
    assert.ok(wrong.message.includes(prefix+"."));
    const missing=problem(t,{action:prefix+"."});
    assert.notEqual(missing.message,wrong.message);
    assert.match(missing.message,/after/);
    assert.ok(!problem(t,{}));
    assert.ok(!problem(t,{action:prefix+".media.list"}));
  }
});
test("link: reject whitespace and stray dots before device selection",()=>{
  for (const action of [" bt.status","bt.status ","bt.s t","bt..status","bt.a..b","bt.b.","bt.\u0001","",false,null]) {
    const err=problem("link.bt",{action});assert.equal(err?.field,"action",JSON.stringify(action));
    assert.equal(err?.error_code,"INVALID_ARGUMENTS");
  }
});
if(bridge){
  for(const [name,fallback] of [["notes.links",200],["notes.search_rest",100]]){
    test(name+" keeps decimal strings on the wire and applies the native limit",()=>{
      for(const limit of ["1","5","050","100","200","500",undefined]){
        const args=limit===undefined?{}:{limit};
        assert.ok(!problem(name,args,schema));
        const p=bridge.prepareForwardArgs(name,args,schema);
        assert.deepEqual(p.forwardArgs,args);
        assert.equal(p.requestedLimit,limit===undefined?fallback:Number(limit));
      }
      for(const limit of ["0","501","1.0","-1"," 5","5 ","5\n","",true,5,null]){
        const err=problem(name,{limit},schema);
        assert.equal(err?.field,"limit",JSON.stringify(limit));
        assert.equal(err?.error_code,"INVALID_ARGUMENTS");
      }
      const legacy={properties:{}};
      assert.ok(!problem(name,{limit:5},legacy));
      assert.deepEqual(bridge.prepareForwardArgs(name,{limit:5},legacy),{forwardArgs:{},requestedLimit:5});
    });
  }
  test("string-and-integer schema accepts decimal limit strings",()=>{
    const union={properties:{limit:{type:["string","integer"]},query:{type:"string"}}};
    for(const name of ["notes.links","notes.search_rest"]){
      for(const limit of ["5",5]){
        assert.ok(!problem(name,{limit},union));
        assert.equal(bridge.prepareForwardArgs(name,{limit},union).requestedLimit,5);
      }
      assert.equal(problem(name,{limit:"0"},union).field,"limit");
      assert.equal(problem(name,{limit:"abc"},union).field,"limit");
    }
  });
  const links=(offset,values,total,limit=200)=>{
    const end=offset+values.length;
    const original={broken_count:total,broken_targets:values,link_targets:total+50,offset:String(offset),
      next_offset:end<total?String(end):null,truncated:end<total,limit};
    const r=bridge.normalizeToolResult("notes.links",{offset:String(offset)},wrap(original),limit);
    if(!r.isError)assert.ok(Buffer.byteLength(r.content[0].text)<=65536);
    return check(r);
  };
  test("links total means all broken targets, not the page size",()=>{
    const p=links(50,["a","b","c"],70,3);
    assert.equal(p.total_count,70);assert.equal(p.returned_count,3);
    assert.equal(p.next_offset,"53");assert.equal(p.truncated,true);
    const end=links(70,[],70);
    assert.equal(end.next_offset,null);assert.equal(end.returned_count,0);assert.equal(end.total_count,70);
  });
  test("links: byte-limited pages continue at the first omitted item",()=>{
    const rows=Array.from({length:419},(_,i)=>i+"한글".repeat(150));
    const seen=[];
    for(let i=0;i<rows.length;){
      const p=links(i,rows.slice(i,i+200),rows.length);
      assert.ok(p.returned_count>0);
      assert.equal(p.total_count,rows.length);
      assert.equal(p.returned_count,p.broken_targets.length);
      seen.push(...p.broken_targets);i+=p.returned_count;
      assert.equal(p.next_offset,i<rows.length?String(i):null);
      assert.equal(p.truncated,i<rows.length);
    }
    assert.deepEqual(seen,rows);
  });
  test("links: one oversized item is an error and primary failures survive",()=>{
    assert.equal(links(0,["큰".repeat(24000)],1).reason_code,"RESULT_TOO_LARGE");
    const fail={ok:false,error_code:"INVALID_PATH",message:"unreadable",broken_targets:[]};
    const r=bridge.normalizeToolResult("notes.links",{},wrap(fail,true),200);
    assert.ok(r.isError);assert.equal(check(r).reason_code,"INVALID_PATH");
  });
  test("REST keeps its full count, requested slice and upstream truncated flag",()=>{
    const r=check(bridge.normalizeToolResult("notes.search_rest",{limit:"5"},wrap({
      total:15,returned:5,stdout:"[0,1,2,3,4]",truncated:true}),5));
    assert.equal(r.total_count,15);assert.equal(r.returned_count,5);assert.equal(r.truncated,true);
  });
  test("Omnisearch client limit is an integer from 1 to 50, default 50",()=>{
    const tool={name:"notes.search_omnisearch",description:"Optional limit is 1-500 and defaults to 100. Search the plugin.",inputSchema:schema};
    const a=bridge.enrichCatalog({tools:[tool]});
    const t=a.tools[0];
    assert.doesNotMatch(t.description,/1-500|defaults to 100/);
    assert.match(t.description,/default[s ]*(to )?50/i);assert.match(t.description,/Search the plugin/);
    assert.equal(t.inputSchema.properties.limit.type,"integer");assert.equal(t.inputSchema.properties.limit.maximum,50);
    assert.ok(!problem(tool.name,{limit:50},schema));
    assert.equal(problem(tool.name,{limit:51},schema).field,"limit");
    assert.deepEqual(a,bridge.enrichCatalog(a));
  });
  test("search: outer allowed values match the actual validators",()=>{
    const cats=["general","news","images","videos","music","files","it","science","social media","map"];
    for(const [name,field,allowed,bad] of [
      ["fetch.jina","accept",["text/plain","application/json"],"text/markdown"],
      ["search.searxng_global","categories",cats,"web"],["search.searxng_cn","categories",cats,"books"]]){
      for(const item of ["bogus",bad]){
        const err=problem(name,{[field]:item});
        assert.deepEqual(err?.allowed_values,allowed);assert.equal(err.field,field);
      }
      for(const item of allowed)assert.ok(!problem(name,{[field]:item}));
    }
  });
  test("client hints describe the wrapper and preserve unrelated program contracts",()=>{
    for(const [name,code] of [["archive.archivebox","NOT_CONFIGURED"],["download.gallery_dl","EXECUTABLE_NOT_FOUND"],["search.one_search","EXECUTABLE_NOT_FOUND"],["fetch.scrapling","PROGRAM_NOT_FOUND"]]){
      const original={name,description:"Upstream details; a missing program returns PROGRAM_NOT_FOUND. Keep this."};
      const a=bridge.enrichCatalog({tools:[original]});
      const desc=a.tools[0].description;
      assert.ok(desc.includes(code));assert.match(desc,/Keep this/);
      if(code!=="PROGRAM_NOT_FOUND")assert.doesNotMatch(desc,/PROGRAM_NOT_FOUND/);
      assert.deepEqual(a,bridge.enrichCatalog(a));
    }
  });
}
