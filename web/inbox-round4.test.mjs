import test from "node:test";
import assert from "node:assert/strict";
import {resolve} from "node:path";
import {pathToFileURL} from "node:url";
import {environmentResult, providerInput, providerResult, searchFeedback} from "./feedback.mjs";
import {resolveCategoryCall} from "./chatgpt_categories.mjs";

const bridge=process.argv[2] && await import(pathToFileURL(resolve(process.argv[2])));
const wrapped=(data,isError=false)=>({structuredContent:data,content:[{type:"text",text:JSON.stringify(data)}],isError});
const mirror=r=>{
  assert.deepEqual(JSON.parse(r.content[0].text),r.structuredContent);
  return r.structuredContent;
};
const invalid=(t,a)=>bridge?bridge.validateToolInput(t,a)?.structuredContent:providerInput(t,a);
test("admin validation identifies missing and blank fields",()=>{
  for(const [name,field] of [["gateway.allow_callback","uri"],["gateway.revoke","client_id"]]){
    for(const args of [{},{[field]:""},{[field]:null}]){
      const error=invalid(name,args);
      assert.equal(error.error_code,"INVALID_ARGUMENTS");
      assert.equal(error.field,field);
      assert.equal(error.received,args[field]);
    }
  }
});
test("nonzero exits promote JSON errors but keep explicit messages",()=>{
  for(const stream of ["stderr","stdout"]){
    const data={ok:false,error_code:"NON_ZERO_EXIT",message:"NON_ZERO_EXIT",[stream]:'{"error":"ArgumentException"}'};
    const result=providerResult("hands.nexus",{},wrapped(data,true));
    assert.equal(mirror(result).message,"ArgumentException");
    assert.match(result.structuredContent.display_error,/NON_ZERO_EXIT: ArgumentException/);
    data.message="specific";
    assert.equal(providerResult("hands.nexus",{},wrapped(data,true)).structuredContent.message,"specific");
  }
});
const show=(name,description="")=>{
  const tools=[{name,description,inputSchema:{type:"object",properties:{}},annotations:{readOnlyHint:false}}];
  const d=resolveCategoryCall(/^(notes|wiki)\./.test(name)?"joons_obsidian":"joons_link",{},bridge.enrichCatalog({tools})).result.structuredContent;
  return Object.values(d.groups).flat().at(0);
};
test("reject blank source commands before adding a Windows encoding prefix",()=>{
  for(const shell of ["powershell","pwsh","cmd","sh","bash"]){
    for(const command of [""," \t ","\u3000"]){
      assert.equal(invalid("exec.run",{target_pc:"JOONS-BRAIN",command,shell})?.field,"command");
    }
    assert.ok(!invalid("exec.run",{target_pc:"JOONS-BRAIN",command:" echo 1 ",shell}));
  }
});
test("a signal is different from a timeout or a successful command",()=>{
  const value={exit_code:null,timed_out:false,stdout:"partial",stderr:""};
  const r=searchFeedback("exec.run",{},wrapped(value));
  assert.equal(r.isError,true);
  assert.equal(mirror(r).reason_code,"MISSING_EXIT_STATUS");
  assert.equal(r.structuredContent.stdout,"partial");
  const timeout=searchFeedback("exec.run",{},wrapped({...value,timed_out:true}));
  assert.equal(timeout.structuredContent.reason_code,"TIMEOUT");
  const failed=wrapped({...value,ok:false,error_code:"SSH_FAILED"},true);
  assert.equal(searchFeedback("exec.run",{},failed),failed);
  const other=wrapped({exit_code:null});
  assert.equal(searchFeedback("exec.run",{},other),other);
});
test("environment handshake errors have a safe host and stage only",()=>{
  const pc="JOONS-DSKT",bad="TEST_VALUE_MUST_NOT_LEAK";
  const failed=wrapped({error_code:"TOOL_ERROR",message:"remote MCP handshake failed on host 'JOONS-DSKT' (no fallback): "+bad,stderr:bad,variables:{example:bad}},true);
  const r=environmentResult({target_pc:pc},failed);
  assert.equal(r.isError,true);
  assert.match(mirror(r).display_error,/JOONS-DSKT.*handshake.*no fallback/i);
  assert(!JSON.stringify(r).includes(bad));
  for(const target_pc of ["JOONS-BRAIN",bad,"JOONS-"+bad,undefined]){
    const d=environmentResult({target_pc},failed);
    assert.doesNotMatch(JSON.stringify(d),/handshake|TEST_VALUE_MUST_NOT_LEAK/);
  }
});
test("only optional folders can be omitted",()=>{
  assert.match(invalid("notes.list",{path:" "}).message,/omit/i);
  for(const tool of ["wiki.sources","notes.read","notes.write"]){
    assert.doesNotMatch(invalid(tool,{path:"  "}).message,/omit/i);
  }
  assert.match(invalid("wiki.sources",{path:" "}).message,/"\."/);
  assert.ok(!invalid("wiki.sources",{path:"."}));
});
test("show the native action defaults without dispatching an incomplete action",()=>{
  for(const [name,action]of [["bt","bt.status"],["music","music.status"],["transfer","transfer.describe"],["ui","ui.status"]]){
    const t="link."+name;
    if(bridge) assert(show(t).description.includes(action));
    assert.ok(!invalid(t,{}));
    assert.ok(!invalid(t,{action}));
    for(const a of ["",name+".",name+".  ","other.status",null])
      assert.equal(invalid(t,{action:a})?.field,"action");
  }
});
test("reject bad RSS item limits before issuing a request",()=>{
  for(const tail of ["bogus","-1","","1.5","%20","1&limit=2","999999999999999999999"]){
    assert.equal(invalid("feed.rsshub",{route:"/test/1?%6cimit="+tail})?.field,"route.limit");
  }
  for(const route of ["/test/1","/test/1?limit=0","/test/1?limit=1","/test/1?limit=%32&x=1","/test/1?other=limit%3Dnot"]){
    assert.ok(!invalid("feed.rsshub",{route}));
  }
});
test("do not confuse the Trafilatura warning or a URL with a response status",()=>{
  const diagnostic="WARNING:trafilatura.cli_utils:No result for URL: https://example.org/error/500";
  for(const [line,code]of [
    ["ERROR:trafilatura.downloads:not a 200 response: 404 for URL https://example.org","UPSTREAM_HTTP_ERROR"],
    ["ERROR:trafilatura.downloads:too many redirects","TOO_MANY_REDIRECTS"],
    ["ERROR:trafilatura.core:not valid HTML","INVALID_CONTENT"],
    ["","EMPTY_OUTPUT"]]){
    const result=providerResult("fetch.trafilatura",{},wrapped({empty:true,stdout:"",exit_code:126,
      stderr:line+"\n"+diagnostic},true));
    const data=mirror(result);
    assert.equal(data.error_code,code);
    assert.equal(data.http_status,code==="UPSTREAM_HTTP_ERROR"?404:undefined);
    assert.doesNotMatch(data.display_error,/500|DependencyWarning/);
  }
  const d=providerResult("fetch.trafilatura",{},wrapped({empty:true,stdout:"",exit_code:0,stderr:"DependencyWarning: incompatible",error_code:"EMPTY_OUTPUT"},true));
  assert.match(mirror(d).message,/no extracted content/i);
  assert.doesNotMatch(d.structuredContent.display_error,/DependencyWarning/);
});
if(bridge){
  test("target prefix matches the host case policy",()=>{
    for(const target_pc of ["joons-seattle","JOONS-seattle","JoOnS-Seattle"])
      assert.ok(!invalid("files.list",{target_pc}));
    assert.equal(invalid("files.list",{target_pc:"other-seattle"}).error_code,"INVALID_TARGET_PC");
  });
  test("wiki roots use a required dot and the file schema describes clean text",()=>{
    const root=show("wiki.sources","Use an empty path only for the vault root.");
    assert.match(root.description,/Use "\." for the vault root/);
    const description="True when text decoding replaced invalid UTF-8. Omitted for clean text and mode=info. Independent of truncation.";
    const field=Object.freeze({type:"boolean",description});
    const outputSchema=Object.freeze({type:"object",properties:Object.freeze({encoding_lossy:field})});
    const raw={tools:["files.read","notes.read"].map(name=>({name,outputSchema}))};
    const cat=bridge.enrichCatalog(raw);
    assert.deepEqual(bridge.enrichCatalog(cat),cat);
    assert.deepEqual(cat.tools[1],raw.tools[1]);
    const tools=bridge.withUnderscoreAliases(cat).tools;
    for(const name of ["files.read","files_read"]){
      const next=tools.find(t=>t.name===name).outputSchema.properties.encoding_lossy;
      assert.equal(next.type,"boolean");
      assert.match(next.description,/False for clean text\. Omitted for mode=info\./);
    }
    assert.equal(field.description,description);
  });
  test("Unicode tag length follows code points",()=>{
    for(const tool of ["deploy.plan","deploy.versions"]){
      for(const n of [1,65,128]) assert.ok(!invalid(tool,{tag:"😀".repeat(n)}));
      assert.equal(invalid(tool,{tag:"😀".repeat(129)}).received_length,129);
      assert.equal(invalid(tool,{tag:""}).field,"tag");
      assert.equal(invalid(tool,{tag:17}).field,"tag");
    }
  });
  test("a missing DU path and a blank path are distinct",()=>{
    assert.equal(invalid("files.du",{path:" "}).reason_code,"INVALID_PATH");
    assert.equal(invalid("files.du",{}).reason_code,"INVALID_ARGUMENTS");
  });
  test("page through the plugin window without implying a vault-wide total",()=>{
    const name="notes.search_omnisearch";
    const rows=Array.from({length:50},(_,i)=>({i,title:"한글".repeat(260)}));
    const original={type:"object",properties:{query:{type:"string"}}};
    const cat=bridge.enrichCatalog({tools:[{name,description:"Search notes.",inputSchema:original}]});
    const schema=cat.tools[0].inputSchema;
    assert.equal(schema.properties.limit.maximum,50);
    assert.equal(schema.properties.offset.type,"integer");
    assert.match(show(name).description,/next_offset/);
    assert.equal(schema.properties.offset.minimum,0);
    assert.equal(schema.properties.offset.maximum,49);
    assert.equal(original.properties.offset,undefined);
    assert.deepEqual(bridge.enrichCatalog(cat),cat);
    for(const bad of [{offset:-1},{offset:50},{offset:"1"},{limit:51},{limit:0},{limit:500}]){
      assert.equal(bridge.validateToolInput(name,{query:"q",...bad},original).structuredContent.reason_code,"INVALID_ARGUMENTS");
    }
    const page=(offset,a=rows,limit=50)=>{
      const args={query:"q",limit,offset};
      assert.ok(!bridge.validateToolInput(name,args,original));
      const req=bridge.prepareForwardArgs(name,args,original);
      assert.deepEqual(req.forwardArgs,{query:"q"});
      const result=bridge.normalizeToolResult(name,args,wrapped({stdout:JSON.stringify(a),stderr:"",exit_code:0}),req.requestedLimit);
      assert(Buffer.byteLength(result.content[0].text)<=65536);
      return mirror(result);
    };
    const first=page(0);
    assert(first.returned_count>0 && first.returned_count<50);
    assert.equal(first.returned_count,first.next_offset);
    assert.equal(first.total_count,50);
    assert.equal(first.total_count_scope,"provider_response");
    assert.equal(first.provider_limit_reached,true);
    const next=page(first.next_offset);
    assert.deepEqual([...JSON.parse(first.stdout),...JSON.parse(next.stdout)],rows);
    assert.equal(next.next_offset,null);
    assert.equal(next.truncated,false);
    assert.equal(page(0,rows.slice(0,4),3).next_offset,3);
    assert.equal(page(0,rows.slice(0,4),3).provider_limit_reached,false);
    assert.equal(page(0,[]).next_offset,null);
    assert.equal(page(0,[{title:"큰".repeat(24000)}]).reason_code,"RESULT_TOO_LARGE");
    assert.equal(page(3,rows.slice(0,2)).returned_count,0);
    assert.ok(!invalid("notes.search_rest",{limit:500}));
    assert.ok(!invalid("notes.links",{limit:500}));
  });
}
