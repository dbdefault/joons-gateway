import test from 'node:test';
import assert from 'node:assert/strict';
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
import * as f from './feedback.mjs';
const adapter=process.argv[2]? await import(pathToFileURL(resolve(process.argv[2]))):null;
const brain='JOONS-BRAIN', sea='JOONS-SEATTLE';
const invalid=(name,args)=>adapter?adapter.validateToolInput(name,args)?.structuredContent:f.providerInput(name,args);
const wrap=(data,meta={})=>({structuredContent:data,isError:false,content:[{type:'text',text:JSON.stringify(data)}],_meta:meta});
function result(name,args,data,meta={}) {
  const input=wrap(data,meta), prior=structuredClone(input);
  const normalized=adapter?adapter.normalizeToolResult(name,args,input):f.providerResult(name,args,input);
  assert.deepEqual(input,prior);
  const out=f.formatFailure(f.searchFeedback(name,args,normalized));
  assert.deepEqual(JSON.parse(out.content[0].text),out.structuredContent);
  return out.structuredContent;
}
const searx='search.searxng_global';
const trace={request_id:'63965037-8af8-42cb-a806-9df1c2437726',requested_host:sea,resolved_host:sea,
 executed_on:sea,host_os:'linux',phase:'response',outcome:'error',elapsed_ms:16,dispatch_ms:14,audit_recorded:true};
for(const name of [searx,'search.searxng_cn']){
  test(name+' preserves upstream errors and structured evidence',()=>{
    for(const error_code of ['INVALID_ARGUMENTS','CONNECTION_FAILED','UPSTREAM_HTTP_ERROR','SEARXNG_UPSTREAM_ERROR']) {
      const item={ok:false,error_code,field:'pageno',message:'original cause',http_status:400,allowed_values:[1]};
      const d=result(name,{engines:'bing'},item);
      for(const [k,v] of Object.entries(item))assert.deepEqual(d[k],v);
    }
  });
  test(name+' never infers unknown engines from zero rows or an empty status list',()=>{
    for(const count of [0,1]) {
      const d=result(name,{engines:'bing'},{ok:true,result_count:count,engine_status:{engines:[]},raw_body:'{"results":[]}'});
      assert.equal(d.ok,true);
      assert.equal(d.error_code,undefined);
    }
  });
  test(name+' flags evidence of extra sources without changing rows',()=>{
    const data={ok:true,result_count:2,engine_status:{engines:[{engine:'bing',count:1},{engine:'arxiv',count:1}]}};
    const d=result(name,{engines:'bing',categories:'general,science'},data);
    assert.equal(d.ok,true);
    assert.deepEqual(d.additional_engines,['arxiv']);
    assert.match(d.warning,/categor/i);
    assert.deepEqual(d.engine_status,data.engine_status);
    const good=result(name,{engines:'bing,arxiv'},data);
    assert.equal(good.additional_engines,undefined);
  });
  test(name+' rejects wrong time range case and whitespace before dispatch',()=>{
    for(const time_range of ['DAY',' day','day ','','  ',false]) {
      const issue=invalid(name,{time_range});
      assert.equal(issue.field,'time_range');
      assert.deepEqual(issue.allowed_values,['day','week','month','year']);
    }
    for(const time_range of ['day','week','month','year'])assert.ok(!invalid(name,{time_range}));
  });
}
test('limits long invalid echoes, preserving the allowed list and field',()=>{
  for(const [name,field,choice] of [[searx,'region','frankfurt'],['archive.archivebox','action','status'],
    ['search.perq','type','free-tier'],['search.perq','category','llm-api']]){
    const d=invalid(name,{[field]:'🦉'.repeat(4500)});
    assert.equal(d.field,field);
    assert.ok(d.allowed_values.includes(choice));
    assert.ok(d.message.includes(choice));
    assert.ok(d.message.length < 1024 && JSON.stringify(d).length<3000);
    assert.ok(d.message.isWellFormed());
    assert.ok(!invalid(name,{[field]:choice}));
  }
});
test('rejects invalid sufficiency thresholds and page numbers',()=>{
  for(const n of [0,-1,1.5,'2',null,Number.MAX_SAFE_INTEGER+1]) {
    assert.equal(invalid('search.web',{min_results:n}).field,'min_results');
    assert.equal(invalid(searx,{pageno:n}).field,'pageno');
  }
  assert.ok(!invalid('search.web',{min_results:1}));
});
test('an explicit no-results outcome is empty, not a general failure with empty=false',()=>{
  const payload={ok:false,exit_code:1,empty:false,error_code:'NO_RESULTS'};
  assert.equal(result('search.one_search',{},payload).empty,true);
  const body=JSON.stringify({ok:false,engine:'bing',error_code:'NO_RESULTS'});
  assert.equal(result('search.one_search',{},{...payload,error_code:'NON_ZERO_EXIT',stdout:body}).empty,true);
  assert.notEqual(result('search.one_search',{},{...payload,error_code:'CONNECTION_FAILED'}).empty,true);
});
test('uses the gateway request id for module failures, without copying arbitrary metadata',()=>{
  const d=result('developer.guide',{}, {ok:false,error_code:'UNKNOWN_TOPIC',joons_trace:{request_id:'fixture'}},
    {'joons/trace':{...trace,not_public:'fixture'}});
  assert.deepEqual(d.joons_trace,trace);
});
test('local preflight failures cannot claim a saved gateway audit record',()=>{
  if(!adapter)return;
  const d=adapter.validateToolInput('files.list',{path:' '}).structuredContent;
  assert.equal(d.joons_trace.audit_recorded,false);
  assert.equal(d.joons_trace.executed_on,null);
  const known=new Map([['gateway.audit',{}]]);
  for(const tool_name of ['http.mcp','http_mcp']) {
    assert.ok(!adapter.validateToolInput('gateway.audit',{tool_name},null,known));
    assert.equal(adapter.prepareForwardArgs('gateway.audit',{tool_name}).forwardArgs.tool_name,'http.mcp');
  }
  assert.ok(adapter.validateToolInput('gateway.audit',{tool_name:'absent.tool'},null,known).isError);
});
test('a newline inside a supplied device cannot hide the guidance',()=>{
  const message="unknown device 'fake\nunit'. registered: sample";
  const d=adapter?adapter.toStructuredToolError('link.status',{device:'fake\nunit'},{message,code:-32602}).structuredContent:
    {display_error:f.causeLine(message)};
  assert.match(d.display_error,/registered: sample/);
  assert.doesNotMatch(d.display_error,/[\r\n]/);
});
test('metadata and help text reach compact clients too',()=>{
  if(!adapter)return;
  const names=['search.one_search','search.openserp','search.semantic_scholar','search.web','search.perq','exec.env'];
  const entries=adapter.enrichCatalog({tools:names.map(name=>({name,description:'Purpose.',inputSchema:{properties:{}}}))}).tools;
  for(const t of entries.slice(0,3))assert.match(t.description,/Seattle only/i);
  for(const field of ['query','fallback','egress_require','target_region','min_results'])assert.ok(entries[3].description.includes(field));
  assert.match(entries[4].description,/limit/);
  assert.equal(entries[5].annotations.destructiveHint,false);
});
test('invalid names give input guidance without reflecting a value',()=>{
  for(const name of ['x=value-here','\0a','x\nz',' ','키'.repeat(90)]) {
    const d=invalid('exec.env',{name});
    assert.equal(d.field,'name');
    assert.equal(d.error_code,'INVALID_ARGUMENTS');
    assert.ok(!JSON.stringify(d).includes('value-here'));
  }
  assert.ok(!invalid('exec.env',{}));
  assert.ok(!invalid('exec.env',{name:'OS'}));
});
test('deduplicate an executable match in PATH order, respecting platform case',()=>{
  const paths=['C:\\bin\\app.EXE','c:/bin/app.exe','D:\\bin\\app.exe','C:\\bin\\app.EXE'];
  const d=result('exec.which',{target_pc:brain},{found:true,matches:paths,path:paths[0]});
  assert.deepEqual(d.matches,[paths[0],paths[2]]);
  const paths2=['/bin/App','/bin/app','/bin/app'];
  assert.deepEqual(result('exec.which',{target_pc:sea},{found:true,matches:paths2}).matches,paths2.slice(0,2));
});

test('the two bounded Argus queries reject clamping',()=>{
  for(const [operation,field,min,max] of [['get_history_series','points',1,200],['list_startup_items','offset',0,10000]]) {
    for(const v of [min-1,max+1,false,1.5,"10"]) {
      const d=invalid('check.argus_query',{operation,[field]:v,target_pc:brain});
      assert.equal(d.field,field);
      assert.ok(d.message.includes(String(max)));
    }
    for(const v of [min,max])assert.ok(!invalid('check.argus_query',{operation,[field]:v,target_pc:brain}));
    assert.ok(!invalid('check.argus_query',{operation,target_pc:brain}));
  }
});
test('a zero-argument device call does not discard unexpected fields',()=>{
  assert.ok(!invalid('link.devices',{}));
  for(const args of [{unexpected:1},{target_pc:'JOONS-UNKNOWN'},{target_pc:sea}])assert.ok(invalid('link.devices',args));
});
test('call and contact paging only accepts integer offsets from zero',()=>{
  for(const name of ['link.calls','link.contacts']){
    for(const offset of [-1,1.5,'4'])assert.equal(invalid(name,{params:{offset}}).field,'params.offset');
    for(const offset of [0,8])assert.ok(!invalid(name,{params:{offset}}));
  }
});
test('reject ambiguous Windows paths and whitespace on every OS',()=>{
  for(const name of ['notes.list','wiki.sources','notes.read']) {
    for(const target_pc of [brain,sea])assert.equal(invalid(name,{path:'   ',target_pc}).field,'path');
    for(const path of ['note.md ','x./note.md','a\\sub.\\b','README.md.',' . '])
      assert.equal(invalid(name,{target_pc:brain,path}).field,'path');
    assert.ok(!invalid(name,{target_pc:brain,path:'A folder/note.md'}));
    assert.ok(!invalid(name,{target_pc:sea,path:'note.md.'}));
  }
});
test('bound console input by encoded size, preserving normal no-match text',()=>{
  for(const query of ['z'.repeat(4090),'생'.repeat(3000)])assert.equal(invalid('notes.search_cli',{target_pc:brain,query}).field,'query');
  const d=result('notes.search_cli',{target_pc:brain},{exit_code:0,stdout:'',stderr:''});
  assert.equal(d.ok,false);
  assert.equal(d.error_code,'EMPTY_OUTPUT');
  assert.notEqual(result('notes.search_cli',{target_pc:brain},{exit_code:0,stdout:'No matches found.',stderr:''}).ok,false);
});
test('distinguish oversized REST input from an unavailable Obsidian API',()=>{
  for(const name of ['notes.search_rest','notes.search_omnisearch']){
    assert.equal(invalid(name,{query:'생'.repeat(2000)}).field,'query');
    for(const query of ['z'.repeat(9000),'생'.repeat(1500)])assert.ok(!invalid(name,{query}));
    if(adapter){
      const d=adapter.toStructuredToolError(name,{},new Error('Obsidian app or plugin not running? curl: (22) The requested URL returned error: 431')).structuredContent;
      assert.equal(d.http_status,431);
      assert.match(d.message,/query/i);
      assert.doesNotMatch(d.message,/plugin/i);
    }
  }
});
test('reject unsupported controls at the correct argument index before launching browsers',()=>{
  for(const name of ['browser.playwright_headless','browser.playwright_mcp','browser.lightpanda']){
    assert.equal(invalid(name,{args:['--version','x\0y']}).field,'args[1]');
    const args=['--version','x\ny'];
    if(name!=='browser.lightpanda')assert.equal(invalid(name,{target_pc:brain,args}).field,'args[1]');
    assert.ok(!invalid(name,{target_pc:sea,args}));
  }
});
test('no listener, timezone fallback or non-ASCII capture switch on bad input',()=>{
  for(const port of ['-1','wrong','65536','123.4','']){
    for(const args of [['--port',port],['--port='+port]])assert.ok(invalid('browser.playwright_mcp',{args}));
  }
  for(const port of ['0','2312','65535'])assert.ok(!invalid('browser.playwright_mcp',{args:['--port',port]}));
  for(const zone of ['','Mars/Nowhere','Asia/NotHere','+02:00'])assert.ok(invalid('browser.lightpanda',{args:['fetch','--timezone',zone]}));
  for(const zone of ['UTC','Europe/Paris','Asia/Seoul'])assert.ok(!invalid('browser.lightpanda',{args:['fetch','--timezone='+zone]}));
  assert.ok(invalid('screen.maim',{args:['--bad-📷']}));
  assert.ok(!invalid('screen.maim',{args:['--help']}));
});
test('help failures identify the subcommand, preserving genuine error text',()=>{
  const bad={exit_code:1,stderr:'Usage: npx playwright [options] [command]\n'};
  const d=result('browser.playwright_headless',{args:['help','missing']},bad);
  assert.match(d.message,/missing/);
  assert.equal(d.ok,false);
  const e=result('browser.playwright_mcp',{args:[]},{exit_code:1,stderr:'node:net:19\nError: listen EROFS\n at source'});
  assert.match(e.message,/listen EROFS/);
});
test('a Lightpanda fetch ending before the HTTP response is incomplete',()=>{
  for(const http_status of [0,200]){
    const d=result('browser.lightpanda',{args:['fetch','--json']},{ok:true,exit_code:0,stdout:JSON.stringify({http_status,content:'<!DOCTYPE html>',error:null})});
    assert.equal(d.ok,http_status===200);
    if(!http_status)assert.equal(d.error_code,'LOAD_INCOMPLETE');
  }
});
test('nonzero duplicate findings are distinct from failed or partial scans',()=>{
  const sample={exit_code:11,program:'czkawka_cli',stdout:'Found 7 duplicated files which in 6 groups',stderr:'',truncated:false};
  const found=result('files.dupes',{},sample);
  assert.equal(found.ok,true);
  assert.equal(found.exit_code,11);
  for(const patch of [{stderr:'Permission denied'},{timed_out:true},{error_code:'READ_FAILED',ok:false},{program:'other'},{stdout:''}])
    assert.equal(result('files.dupes',{},{...sample,...patch}).ok,false);
});
test('permissions are not a normal empty directory or a duplicate-free result',()=>{
  for(const name of ['files.list','files.find','files.dupes','files.diff','files.search']){
    const data={exit_code:0,stderr:'Skipped fixture: Permission denied (os error 13)',stdout:''};
    if(name==='files.dupes')Object.assign(data,{exit_code:11,stdout:'Not found any duplicates.\nCannot open dir: Permission denied',stderr:''});
    const d=result(name,{},data);
    assert.equal(d.ok,false);
    assert.equal(d.error_code,'PERMISSION_DENIED');
  }
  assert.notEqual(result('files.search',{},{exit_code:0,stdout:'Permission denied',stderr:''}).ok,false);
});
test('scrapling trusts response logs, never HTTP-like text in the page',()=>{
  for(const status of [204,404,500]) {
    const d=result('fetch.scrapling',{},{exit_code:0,ok:true,stdout:'<html></html>',stderr:'INFO: Fetched ('+status+') <GET https://example.org>'});
    assert.equal(d.http_status,status);
    assert.equal(d.empty,true);
    assert.equal(d.ok,false);
    assert.ok(d.message.includes(String(status)));
  }
  assert.equal(result('fetch.scrapling',{},{exit_code:0,ok:true,stdout:'INFO: Fetched (404)',stderr:''}).ok,true);
});
test('report the extraction dependency or empty output only on positive evidence',()=>{
  const tr={exit_code:126,empty:true,ok:false,error_code:'TOOL_ERROR',stdout:'',stderr:'WARNING:trafilatura.cli_utils:No result for URL: https://example.org'};
  assert.equal(result('fetch.trafilatura',{},tr).error_code,'EMPTY_OUTPUT');
  const d=result('fetch.trafilatura',{},{...tr,stderr:"Failed to parse: Unable to parse URL without the 'idna' module\n"+tr.stderr});
  assert.match(d.message,/idna/);
  assert.notEqual(d.error_code,'EMPTY_OUTPUT');
  assert.notEqual(result('fetch.trafilatura',{},{...tr,stderr:'Permission denied'}).error_code,'EMPTY_OUTPUT');
});
test('bound a non-feed HTML body without altering a real feed',()=>{
  const raw_body='<html>'+'생'.repeat(7000)+'</html>';
  const d=result('feed.rsshub',{route:'/'},{ok:false,error_code:'INVALID_FEED',http_status:200,raw_body});
  assert.ok(d.raw_body_truncated && Buffer.byteLength(d.raw_body)<2000);
  assert.equal(d.http_status,200);
  assert.match(d.message,/feed/i);
  assert.equal(result('feed.rsshub',{route:'/x'},{ok:true,http_status:200,raw_body}).raw_body,raw_body);
});
test('encode international links and RSS routes once without encoding delimiters twice',()=>{
  if(!adapter)return;
  for(const [name,field,raw] of [['feed.rsshub','route','/한글/🔬?a=%20&x=2'],['fetch.jina','url','https://example.org/한글/🔬?a=%20&x=2']]){
    const args={[field]:raw};
    const one=adapter.prepareForwardArgs(name,args).forwardArgs;
    assert.match(one[field],/%ED%95%9C/);
    assert.ok(one[field].endsWith('?a=%20&x=2'));
    assert.deepEqual(adapter.prepareForwardArgs(name,one).forwardArgs,one);
    assert.equal(args[field],raw);
  }
});

test('all provider preflights reject non-public literal destinations without connecting',()=>{
  for(const name of ['fetch.jina','fetch.trafilatura','fetch.extract','fetch.scrapling','fetch.crawl4ai','fetch.firecrawl']){
    for(const host of ['localhost','localhost.','host.internal','intranet','127.0.0.1','10.0.0.1','192.168.1.1','169.254.1.1','[::1]','[fe80::1]','[::ffff:127.0.0.1]']){
      const d=invalid(name,{url:'https://'+host+'/fixture'});
      assert.equal(d.error_code,'BLOCKED_URL',host);
      assert.equal(d.field,'url');
    }
    assert.ok(!invalid(name,{url:'https://example.org/test'}));
    assert.ok(!invalid(name,{url:'https://1.1.1.1/'}));
    assert.ok(!invalid(name,{url:'https://www.도메인.example/한국어'}));
    assert.ok(!invalid(name,{url:'https://[2606:4700:4700::1111]/'}));
    const d=invalid(name,{url:'https://fixture:fake@example.org/'});
    assert.equal(d.error_code,'BLOCKED_URL');
    assert.ok(!JSON.stringify(d).includes('fake'));
  }
});
test('alias descriptions refer only to existing pairs, never rewrite internet host names',()=>{
  if(!adapter)return;
  const result=adapter.withUnderscoreAliases({tools:[{name:'fetch.extract',description:'Use search.web on example.org'},{name:'search.web',description:'See fetch.extract'}]});
  assert.equal(result.tools.find(t=>t.name==='fetch_extract').description,'Use search_web on example.org');
  assert.equal(result.tools[0].description,'Use search.web on example.org');
  assert.deepEqual(adapter.withUnderscoreAliases(result), result);
});
test('invalid trace data cannot be re-used as audit evidence',()=>{
  if(!adapter)return;
  const spoof={...trace,request_id:'invalid-id'};
  const d=result('developer.guide',{}, {ok:false,error_code:'UNKNOWN_TOPIC'}, {'joons/trace':spoof});
  assert.notEqual(d.joons_trace.request_id,spoof.request_id);
  assert.equal(d.joons_trace.audit_recorded,false);
});
