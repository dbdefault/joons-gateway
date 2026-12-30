import assert from 'node:assert/strict';
import test from 'node:test';
import {formatFailure, fileFailureData, webWriteHint, contentLimitError, requestBodyError, MAX_REQUEST_BYTES} from './feedback.mjs';
const data={error_code:"VAULT_NOT_FOUND",message:"No vault"};
const image={type:"image",data:"abc",mimeType:"image/png"};
const original={isError:true,structuredContent:data,content:[{type:"text",text:JSON.stringify(data)},image]};
const r=formatFailure(original);
assert.equal(r.isError,true);
assert.equal(r.content.length,2);
assert.equal(r.content[1],image);
assert.deepEqual(JSON.parse(r.content[0].text),r.structuredContent);
r.structuredContent.error_code="INVALID_ARGUMENT";
assert.equal(r.structuredContent.reason_code,"VAULT_NOT_FOUND");
assert.equal(r.structuredContent.display_error,"VAULT_NOT_FOUND: No vault");
assert.equal(data.error_code,"VAULT_NOT_FOUND");
assert.equal(formatFailure({...original,isError:false}).structuredContent,data);
assert.deepEqual(formatFailure({...original,content:[image]}).content.slice(1),[image]);
console.log("failure display, normalization, image preservation OK");

test("text-only MCP failures retain their code, extra content and metadata",()=>{
  const block={type:"text",text:JSON.stringify(data,null,2),annotations:{audience:["user"]}};
  const input={isError:true,content:[block,image]};
  const out=formatFailure(input);
  assert.equal(out.structuredContent?.reason_code,"VAULT_NOT_FOUND");
  assert.equal(out.structuredContent.display_error,"VAULT_NOT_FOUND: No vault");
  assert.equal(out.content.length,2);
  assert.deepEqual(out.content[0].annotations,block.annotations);
  assert.deepEqual(JSON.parse(out.content[0].text),out.structuredContent);
  assert.equal(out.content[1],image);
  assert.equal(input.content[0],block);
  assert.deepEqual(formatFailure(out),out);
  for (const text of ["plain text","null","{}",'{"error_code":"bad code"}']) {
    const unparsed={isError:true,content:[{type:"text",text}]};
    assert.equal(formatFailure(unparsed),unparsed);
  }
});

test("invalid display fields cannot shadow a valid upstream code",()=>{
  for(const reason_code of [null,"",{},"not a code"]){
    const out=formatFailure({isError:true,structuredContent:{...data,reason_code,display_error:null}});
    assert.equal(out.structuredContent.reason_code,"VAULT_NOT_FOUND");
    assert.equal(out.structuredContent.display_error,"VAULT_NOT_FOUND: No vault");
  }
  const normalized={error_code:"INVALID_ARGUMENT",source_error_code:"HTTP_404",display_error:"HTTP_404 — missing page"};
  const out=formatFailure({isError:true,structuredContent:normalized}).structuredContent;
  assert.equal(out.reason_code,"HTTP_404");
  assert.equal(out.error_code,"INVALID_ARGUMENT");
  assert.equal(out.display_error,normalized.display_error);
});

test("a fetch trace with gaps still reports the observed failure",()=>{
  const raw={ok:false,error_code:"TIMEOUT",attempts:[null,{error_code:"TIMEOUT",transport_stage:"READ_BODY"}],
    http_trace:[null,{tls:"FAILED",code:"CERT_HAS_EXPIRED"}]};
  const out=searchFeedback("fetch.extract",{}, {structuredContent:raw});
  assert.equal(out.isError,true);
  assert.equal(out.structuredContent.tls_detail,"CERT_HAS_EXPIRED");
  assert.equal(out.structuredContent.network_failures[0].phase,"READ_BODY");
});

test("a single site filter also applies to domestic retry recommendations",()=>{
  const query={query:"수원회생법원 매각 site:example.org"};
  const inside={engine:"naver",url:"https://notice.example.org/public"};
  const outside={engine:"naver",url:"https://example.org.other.org/public"};
  const check=results=>searchFeedback("search.web",query,{structuredContent:{
    ok:true,raw_body:'{"results":[]}',domestic_retry:{engine:"naver",status:"MATCHED",results}
  }}).structuredContent;
  const noHit=check([outside]);
  assert.deepEqual(noHit.recommended_results,[]);
  assert.equal(noHit.korean_relevance.status,"RECHECK");
  assert.equal(noHit.recommendation_source,undefined);
  assert.deepEqual(noHit.domestic_retry.results,[outside]);
  assert.deepEqual(check([null,outside,inside]).recommended_results.map(r=>r.url),[inside.url]);
  assert.deepEqual(check({}).recommended_results,[]);
});

test("ignore malformed indices, keep row positions and unrelated text",()=>{
  const body=JSON.stringify({results:[null,{url:"https://example.org/"}]});
  const sidecar={type:"text",text:JSON.stringify({raw_body:body,independent:true})};
  for(const indices of [["1",-1,5,null],{}]){
    const raw={ok:true,raw_body:body,lexical_match:{indices,top_matches:[null,{index:"1"},{index:1}]},link_recovery:{links:{}}};
    const out=searchFeedback("search.web",{query:"site:example.org"},{structuredContent:raw,content:[sidecar,image]});
    const d=out.structuredContent;
    assert.deepEqual(d.recommended_results.map(r=>r.original_rank),[2]);
    assert.deepEqual(d.destination_urls,[null,"https://example.org/"]);
    assert.deepEqual(d.lexical_match.top_matches,[null,{index:"1",url:null},{index:1,url:"https://example.org/"}]);
    assert.deepEqual(out.content.slice(1),[sidecar,image]);
    assert.deepEqual(JSON.parse(out.content[0].text),d);
  }
});

test("structured One Search destinations use the same link checks as web results",()=>{
  const results=[null,{url:"javascript:alert(1)"},{url:"https://user@example.org/"},{url:"https://example.org/"}];
  const stdout=JSON.stringify({ok:true,provider:"searxng-google",engine:"google",results});
  const out=searchFeedback("search.one_search",{query:"site:example.org"},{structuredContent:{ok:true,stdout}});
  assert.deepEqual(out.structuredContent.results,results);
  assert.deepEqual(out.structuredContent.destination_urls,[null,null,null,"https://example.org/"]);
  assert.deepEqual(out.structuredContent.recommended_results.map(r=>r.original_rank),[4]);
});

test("a structured adapter failure cannot become a successful empty response",()=>{
  const stdout=JSON.stringify({ok:false,engine:"google",error_code:"RATE_LIMITED",retry_after_ms:150});
  const out=searchFeedback("search.one_search",{}, {structuredContent:{ok:true,stdout}});
  assert.equal(out.isError,true);
  assert.equal(out.structuredContent.ok,false);
  assert.equal(out.structuredContent.reason_code,"RATE_LIMITED");
  assert.equal(out.structuredContent.retry_after_ms,150);
  assert.equal(out.structuredContent.stdout,stdout);
});
import {searchFeedback} from './feedback.mjs';
const urls=['https://x.example.org.fake.com','https://example.org@evil.com','https://x.example.org','https://example.org'];
const raw_body=JSON.stringify({results:urls.map(url=>({url}))});
const input={ok:true,raw_body,lexical_match:{indices:[3,2,0]}};
const got=searchFeedback('search.web',{query:'item site:example.org'},{structuredContent:input}).structuredContent;
assert.deepEqual(got.site_matches.top_matches.map(m=>m.index),[3,2]);
assert.equal(got.raw_body,raw_body);
const failure=searchFeedback('search.one_search',{}, {structuredContent:{binary:'one-search-mcp',ok:false,error:'No such file or directory (os error 2)'}});
assert.equal(failure.structuredContent.reason_code,'EXECUTABLE_NOT_FOUND');
const mirrored=searchFeedback('search.web',{query:'site:example.org test'},{content:[{type:'text',text:JSON.stringify(input)},image]});
assert.equal(mirrored.content[1],image);
assert.deepEqual(JSON.parse(mirrored.content[0].text).site_matches,got.site_matches);
const reply=(name,d,args={})=>searchFeedback(name,args,{structuredContent:d}).structuredContent;
const bing='https://www.bing.com/ck/a?u=a1'+Buffer.from('https://www.example.com/item').toString('base64url');
const rows=[bing,'https://www.google.com/url?q=https%3A%2F%2Fexample.com%2Fx','http:///url?q=random','https://www.bing.com/ck/a?u=a1AA','https://evil.com/url?q=https://example.com'];
const links=reply('search.web',{ok:true,raw_body:JSON.stringify({results:rows.map(url=>({url}))})},{query:'site:example.com test'});
assert.deepEqual(links.site_matches.top_matches.map(x=>x.index),[0,1]);
const e=reply('fetch.extract',{ok:false,error_code:'TLS',http_trace:[{tls:'FAILED',code:'DEPTH_ZERO_SELF_SIGNED_CERT'}],attempts:[{error_code:'TLS'},{error_code:'TIMEOUT'}]});
assert.equal(e.tls_detail,'DEPTH_ZERO_SELF_SIGNED_CERT');
assert.equal(e.network_failures[1].phase,'DEADLINE_PHASE_UNKNOWN');
assert.equal(reply('search.one_search',{ok:false,stdout:JSON.stringify({engine:'google',error_code:'NO_RESULTS'})}).reason_code,'NO_RESULTS');
console.log('site, redirect, TLS, timeout, engine OK')
const one=reply('search.one_search',{ok:true,stdout:JSON.stringify({ok:true,provider:'searxng-google',engine:'google',results:[{url:null,title:'Test'}],partial:true,unresolved_count:1})});
assert.equal(one.result_count,1);
assert.equal(one.partial,true);
assert.deepEqual(one.destination_urls,[null]);
assert.equal(reply('fetch.extract',{ok:false,error_code:'BUDGET_REST',attempts:[{error_code:'BUDGET_REST'}]}).network_failures[0].phase,'PACING_LIMIT');
const stale=reply('search.one_search',{ok:true,stdout:JSON.stringify({ok:true,provider:'searxng-google',engine:'google',results:[{url:null}],cached:true,stale:true,refresh_error:'RATE_LIMITED'})});
assert.equal(stale.stale,true);
assert.equal(stale.refresh_error,'RATE_LIMITED');
const limited=reply('search.one_search',{ok:false,stdout:JSON.stringify({engine:'google',error_code:'ACCESS_RESTRICTED',upstream_skipped:true,retry_after_ms:123})});
assert.equal(limited.retry_after_ms,123);
assert.equal(limited.upstream_skipped,true);
const alt=reply('search.one_search',{ok:true,stdout:JSON.stringify({ok:true,provider:'searxng-yahoo',engine:'yahoo',requested_engine:'google',fallback_used:true,fallback_reason:'ACCESS_RESTRICTED',results:[{url:'https://example.org/'}]})});
assert.equal(alt.actual_engine,'yahoo');
assert.equal(alt.requested_engine,'google');
assert.equal(alt.fallback_reason,'ACCESS_RESTRICTED');
assert.equal(alt.result_count,1);
assert.deepEqual(got.recommended_results.map(r=>r.original_rank),[4,3]);
assert.equal(got.site_matches.match_basis,'hostname');
assert.equal(got.site_matches.domain,'example.org');
const query={query:'topic site:example.org'};
const ranked=reply('search.one_search',{ok:true,stdout:JSON.stringify({ok:true,provider:'searxng-yahoo',engine:'yahoo',requested_engine:'google',fallback_used:true,results:urls.map(url=>({url}))})},query);
assert.deepEqual(ranked.recommended_results.map(m=>m.original_rank),[4,3]);
const empty=reply('search.web',{ok:true,raw_body:JSON.stringify({results:[{url:'http:///url?q=opaque'}]})},query);
assert.equal(empty.site_matches.status,'NO_VERIFIED_URL');
const raw=JSON.stringify({results:[{url:'http:///url?q=abc',engine:'google',title:'Python'},{url:'https://other.org/'}]});
const data8={ok:true,raw_body:raw,link_recovery:{links:[{index:0,url:'https://docs.python.org/3/'}]},lexical_match:{indices:[0],top_matches:[{index:0}]}};
const fixed=reply('search.web',data8,{query:'Python site:docs.python.org'});
assert.equal(fixed.raw_body,raw);
assert.equal(fixed.recommended_results[0].original_rank,1);
assert.equal(fixed.destination_urls[0],'https://docs.python.org/3/');
assert.equal(fixed.lexical_match.top_matches[0].url,fixed.destination_urls[0]);
assert.equal(reply('search.web',data8,{query:'Python'}).destination_urls[1],'https://other.org/');
assert.equal(reply('search.web',{ok:true,raw_body:raw},{query:'Python'}).destination_urls[0],null);
console.log('indexed recovery, original evidence and lexical URLs OK');
const many=[...Array.from({length:6},(_,i)=>({url:'https://community.example.org/'+i})),{url:'https://www.example.org/product'}];
const brand=reply('search.web',{ok:true,raw_body:JSON.stringify({results:many})},{query:'product site:example.org'});
assert.deepEqual(brand.recommended_results.map(r=>r.original_rank),[7,1,2,3,4]);
assert.deepEqual(JSON.parse(brand.raw_body).results,many);
for(const [code,phase] of [['TLS','TLS_EXPIRED'],['TLS','TLS_HOSTNAME'],['TIMEOUT','WAIT_HEADERS'],['TIMEOUT','CONNECT_TIMEOUT'],['TIMEOUT','READ_BODY']]){
 const d=reply('fetch.extract',{ok:false,error_code:code,attempts:[{error_code:code,transport_stage:phase,deadline_s:12}]});
 assert.equal(d.network_failures[0].phase,phase);
 assert.equal(d.network_failures[0].deadline_s,12);
 assert(d.display_error.includes(phase));
}
const diag={history_scope:'process',host_history:[{id:'lab',last_success_at:null}]};
const statusInput={structuredContent:{results:[]},content:[{type:'text',text:JSON.stringify(diag)}]};
assert.strictEqual(searchFeedback('check.status',{},statusInput),statusInput);
const court=(rows,query='"예시상사" 파산 수원회생법원 매각')=>searchFeedback('search.web',{query},{structuredContent:{ok:true,raw_body:JSON.stringify({results:rows})}}).structuredContent;
const samples=[{title:'Landlord insurance',url:'https://example.org/'},{title:'수원회생법원 공고',url:'https://example.kr/a'},{title:'예시 상사',content:'수원회생법원 파산 매각',url:'https://example.kr/b'}];
assert.deepEqual(court(samples).recommended_results.map(x=>x.index),[2,1]);
assert.equal(court(samples).destination_urls[0],samples[0].url);
assert.equal(court(samples).korean_relevance.status,'MATCHED');
assert.equal(court(samples.slice(0,2)).korean_relevance.status,'RECHECK');
assert.equal(court(samples.slice(0,1)).recommended_results.length,0);
assert.equal(court(samples,'"예시상사" 파산 수원회생법원 site:example.org').recommended_results.length,0);
const saved={history_scope:"persistent",host_history:[{id:"a",last_success_at:"2026-01-01T00:00:00Z"}]};
const savedStatus={structuredContent:{results:[]},content:[{type:'text',text:JSON.stringify(saved)}]};
assert.strictEqual(searchFeedback("check.status",{},savedStatus),savedStatus);
for(const code of ["HTTP_404","UPSTREAM_HTTP_ERROR"]){
 const data={ok:false,error_code:code,attempts:[{error_code:code}]};
 const out=formatFailure(searchFeedback("fetch.extract",{},{isError:true,structuredContent:data,content:[{type:"text",text:JSON.stringify(data)}]}));
 assert.deepEqual(JSON.parse(out.content[0].text),out.structuredContent);
 assert.equal(out.structuredContent.error_code,code);
}
const retry=searchFeedback("search.web",{query:'수원회생법원 매각'},{structuredContent:{ok:true,raw_body:'{"results":[]}',domestic_retry:{engine:'naver',status:'MATCHED',results:[{engine:'naver',url:'https://example.org/'},{engine:'naver',url:'javascript:alert(1)'}]}}}).structuredContent;
assert.equal(retry.recommended_results.length,1);
assert.equal(retry.recommendation_source,"naver");
for(const [extra,expected] of [[{link_restriction:'RATE_LIMITED'},'REDIRECT'],[{fallback_reason:'ACCESS_RESTRICTED'},'SEARCH']]){
 const v=reply('search.one_search',{ok:true,stdout:JSON.stringify({ok:true,provider:'searxng-google',engine:'google',results:[{url:null}],...extra})});
 assert.equal(v.restriction_stage,expected);
}
for(const [message,code] of [['Suspended: access denied','ACCESS_RESTRICTED'],['too many requests','RATE_LIMITED'],['timeout','ENGINE_UNAVAILABLE']]){
  const data={ok:false,error_code:'SEARXNG_ENGINES_UNRESPONSIVE',raw_body:JSON.stringify({results:[],unresponsive_engines:[['google',message]]})};
  const input={isError:true,structuredContent:data,content:[{type:'text',text:JSON.stringify(data)},image]};
  const out=formatFailure(searchFeedback('search.searxng_global',{engines:'google'},input));
  assert.equal(out.structuredContent.reason_code,code);
  assert.equal(out.content.length,2);
  assert.equal(out.content[1],image);
  assert.equal(out.structuredContent.raw_body,data.raw_body);
  const mixed={ok:true,raw_body:JSON.stringify({results:[{engine:'bing',url:'https://example.org/'}],unresponsive_engines:[['google',message]]})};
  const ok=searchFeedback('search.web',{query:'example'},{structuredContent:mixed,content:[{type:'text',text:JSON.stringify(mixed)}]});
  assert.equal(ok.structuredContent.google_status,code);
  assert.equal(ok.structuredContent.ok,true);
  assert.equal(ok.content.length,1);
  assert.equal(ok.structuredContent.destination_urls[0],'https://example.org/');
}

{
  const raw = {ok:false,error_code:"HTTP_404",attempts:[{error_code:"HTTP_404"}]};
  const failure = formatFailure({isError:true,structuredContent:raw,content:[{type:"text",text:JSON.stringify(raw)}]});
  assert.equal(failure.isError,true);
  assert.deepEqual(JSON.parse(failure.content[0].text),failure.structuredContent);
  const normalized = {...failure.structuredContent,error_code:"INVALID_ARGUMENT"};
  assert.equal(normalized.reason_code,"HTTP_404");
  assert.equal(normalized.attempts[0].error_code,"HTTP_404");
  assert.equal(JSON.parse(failure.content[0].text).error_code,"HTTP_404");
}

test('The web content limit counts UTF-8 bytes and leaves the caller data untouched', () => {
  const exact = '한😀'.repeat(149796) + 'test';
  assert.equal(Buffer.byteLength(exact), 1048576);
  for (const name of ['files.write','notes.write','wiki.write']) {
    assert.equal(contentLimitError(name, exact), null);
    const error = contentLimitError(name, exact + '안');
    assert.equal(error.error_code, 'CONTENT_TOO_LARGE');
    assert.equal(error.max_content_bytes, 1048576);
    assert.equal(error.content_bytes, 1048579);
    assert.equal(error.max_request_bytes, 2097152);
    assert.equal(error.ok, false);
    assert.equal(error.write_attempted, false);
    assert.ok(!JSON.stringify(error).includes('한😀'));
    const response = formatFailure({isError:true,structuredContent:error,content:[]});
    assert.equal(response.structuredContent.reason_code, 'CONTENT_TOO_LARGE');
    assert.deepEqual(JSON.parse(response.content[0].text), response.structuredContent);
  }
  assert.equal(contentLimitError('files.read', exact + 'X'), null);
  assert.equal(contentLimitError('notes.write', null), null);
  assert.equal(contentLimitError('files.write', 'x'.repeat(91520)), null);
});

test('Size guidance distinguishes serialized requests, file chunks, notes and create-only wiki pages', () => {
  const content = 'x'.repeat(1048577);
  for (const name of ['files.write','notes.write','wiki.write']) {
    const hint = webWriteHint(name);
    const error = contentLimitError(name, content);
    assert.match(hint, /1 MiB UTF-8 content, 2 MiB JSON body/);
    assert.match(hint, /413/);
    if (name === 'wiki.write') {
      assert.match(hint, /absolute_path/);
      assert.match(error.error, /create-only/);
      assert.ok(!('recommended_chunk_bytes' in error));
      assert.doesNotMatch(error.error + hint, /append|split|chunks/i);
    } else {
      assert.equal(error.recommended_chunk_bytes, 65536);
      assert.match(hint, /64 KiB/);
      assert.match(error.error, /64 KiB/);
      assert.match(hint, /character boundaries/);
      if (name === 'files.write') {
        assert.match(hint, /expected_version.*latest successful version_token/);
        assert.match(hint, /verify content before retrying/);
      } else {
        assert.match(hint, /same.*host.*vault.*path/);
        assert.doesNotMatch(hint, /files\.write/);
        assert.match(hint, /expected_version.*version_token/);
        assert.match(hint, /if supported/i);
      }
    }
  }
  assert.equal(webWriteHint('files.read'), '');
});

test('The HTTP body parser explains JSON expansion without mislabeling malformed JSON', () => {
  const content = '\0'.repeat(360000);
  assert.equal(contentLimitError('files.write',content),null);
  assert.ok(Buffer.byteLength(JSON.stringify({content})) > MAX_REQUEST_BYTES);
  for (const large of [true,false]) {
    const d = requestBodyError(large);
    assert.equal(d.ok, false);
    assert.equal(d.max_request_bytes, 2097152);
    assert.equal(d.error_code, large ? 'REQUEST_TOO_LARGE' : 'INVALID_JSON');
    assert.equal(d.reason_code, d.error_code);
    assert.ok(d.display_error.includes(d.reason_code));
    assert.match(d.display_error, large ? /serialized.*UTF-8/ : /valid JSON/);
    assert.ok(!('recommended_chunk_bytes' in d));
  }
});

test('Stale versions preserve recovery details when the provider sends only a lower-case sentence', () => {
  const original = "invalid arguments for module 'joons-files': version mismatch; read the file before retrying";
  const data = fileFailureData(new Error(original));
  assert.equal(data.reason_code, 'VERSION_MISMATCH');
  assert.equal(data.error_code, 'VERSION_MISMATCH');
  assert.equal(data.ok, false);
  const response = formatFailure({isError:true,structuredContent:data,content:[]});
  assert.match(response.structuredContent.display_error, /^VERSION_MISMATCH: .*read the file before retrying/i);
  assert.match(data.hint, /files.read.*version_token/);
  assert.ok(!data.message.includes('joons-files'));
  assert.deepEqual(JSON.parse(response.content[0].text), response.structuredContent);
  assert.equal(fileFailureData(new Error('unrecognized failure')), null);
  assert.equal(fileFailureData('VERSION_MISMATCHED: other'), null);
});

test('Unknown write outcomes remain distinct from rejected stale writes', () => {
  const original = 'module error: WRITE_OUTCOME_UNKNOWN: Lock violation. Read back the file before retrying.';
  const data = fileFailureData(original);
  assert.equal(data.reason_code, 'WRITE_OUTCOME_UNKNOWN');
  assert.match(data.message, /^WRITE_OUTCOME_UNKNOWN: Lock violation/);
  assert.match(data.hint, /may already.*written/i);
  assert.ok(!('write_attempted' in data));
  for (const code of ['WIKI_ROOT_REQUIRED','VAULT_NOT_FOUND','FILE_NOT_FOUND','PARENT_DIRECTORY_NOT_FOUND',
    'FILE_ALREADY_EXISTS','PERMISSION_DENIED','INVALID_PATH','VERSION_MISMATCH']) {
    const result = fileFailureData('module error: '+code+': '+ 'x'.repeat(600));
    assert.equal(result.reason_code, code);
    assert.equal(result.error_code, code);
    assert.ok(result.message.startsWith(code + ': '));
    assert.equal(result.message.length, 512);
  }
  const typed = fileFailureData('FILE_NOT_FOUND: version mismatch; read the file before retrying');
  assert.equal(typed.error_code, 'FILE_NOT_FOUND');
});

test('Forward only allowlisted MCP file reasons, including failures with no marker in the message', () => {
  for (const [code, reason] of [
    [-32603, "EXECUTABLE_NOT_FOUND"],[-32602,"INVALID_PATH"],
    [-32603, "UNTRUSTED_MOUNT"],[-32603,"IO_ERROR"],[-32603,"TIMEOUT"],
    [-32603,"NOT_CONFIGURED"],[-32602,"NOT_FOUND"]
  ]) {
    const detail = {error_code:reason,reason_code:reason,private:"ignored"};
    const err = {code,message:"MCP error " + code + ": module error (joons-files): downstream call failed: fixture: FILE_ALREADY_EXISTS: path",data:detail};
    const payload = fileFailureData(err);
    assert.equal(payload.reason_code,reason);
    assert.equal(payload.error_code,reason);
    assert.equal(payload.message,"fixture: FILE_ALREADY_EXISTS: path");
    assert.equal(payload.ok,false);
    assert.ok(!JSON.stringify(payload).includes('ignored'));
    const r=formatFailure({isError:true,structuredContent:payload,content:[]});
    assert.ok(r.structuredContent.display_error.startsWith(reason + ": "));
    assert.equal(r.isError,true);
  }
  const detail = fileFailureData({code:-32602,data:{error_code:"VERSION_MISMATCH"},
    message:"MCP error -32602: remote call on 'OFFICE' (no fallback): invalid arguments for module 'joons-files': version mismatch; read the file before retrying"});
  assert.equal(detail.message,"version mismatch; read the file before retrying");
  assert.match(detail.hint,/version_token/);
});

test("Reject invalid MCP metadata and marker-like text inside paths", () => {
  const message="FILE_NOT_FOUND: sample";
  for (const data of [
    {reason_code:"FILE_NOT_FOUND"}, {error_code:"FILE_NOT_FOUND",reason_code:"TIMEOUT"},
    {error_code:"FILE_NOT_FOUND",reason_code:null},{error_code:"__proto__"},
    {error_code:["INVALID_PATH"]}, [{error_code:"TIMEOUT"}], "bad"
  ]) {
    assert.equal(fileFailureData({code:-32602,message,data}),null);
  }
  assert.equal(fileFailureData({code:-32601,message,data:{error_code:"TIMEOUT"}}),null);
  for (const s of ["sample.md: FILE_NOT_FOUND: text","not found: version mismatch; read the file before retrying",
    "MCP error -32602: invalid arguments for module 'joons-files': input: WRITE_OUTCOME_UNKNOWN: foo",
    "MCP error -32602: invalid arguments for module 'joons-phone': INVALID_PATH: not a file",
    "MCP error -32602: remote call on 'OFFICE': invalid arguments for module 'joons-files': syntax: VERSION_MISMATCH"
  ]) assert.equal(fileFailureData(s),null);
});

test("Previous MCP transports can still report the leading file code without data", () => {
  for (const head of [
    "MCP error -32602: remote call on 'OFFICE': invalid arguments for module 'joons-files': ",
    "MCP error -32603: module error (joons-obsidian): remote call failed on host 'OFFICE' (no fallback): module error (joons-obsidian): downstream call failed: Mcp error: -32603: ",
  ]) {
    const result=fileFailureData(new Error(head+"PERMISSION_DENIED: stop"));
    assert.equal(result.error_code,"PERMISSION_DENIED");
    assert.equal(result.message,"PERMISSION_DENIED: stop");
  }
});

test("keep the gateway audit label through structured and text-only file failures", () => {
 const trace={request_id:"974dbac5-2326-4839-a949-4903af61ec4d",requested_host:"HOST-A",
  resolved_host:"HOST-A",executed_on:"HOST-A",host_os:"linux",outcome:"error",phase:"response",
  elapsed_ms:11,dispatch_ms:6,audit_recorded:true};
 const message="MCP error -32602: FILE_NOT_FOUND: missing";
 for(const raw of [{error_code:"FILE_NOT_FOUND",reason_code:"FILE_NOT_FOUND"},{}]){
  const err={code:-32602,message,data:{...raw,joons_trace:{...trace,raw_arguments:"PRIVATE_FIXTURE"}}};
  const data=fileFailureData(err);
  assert.equal(data?.reason_code,"FILE_NOT_FOUND");
  assert.deepEqual(data?.joons_trace,trace);
  const final=formatFailure({isError:true,structuredContent:data,content:[]});
  assert.deepEqual(JSON.parse(final.content[0].text),final.structuredContent);
  assert.deepEqual(final.structuredContent.joons_trace,trace);
  assert.ok(!JSON.stringify(final).includes("PRIVATE_FIXTURE"));
 }
 for(const patch of [{request_id:"bad"},{elapsed_ms:-1},{dispatch_ms:12},{audit_recorded:42},
    {executed_on:"other"},{resolved_host:"/private/fixture"},{phase:"forged"},{outcome:"ok"}]){
   const err={code:-32602,message,data:{error_code:"FILE_NOT_FOUND",joons_trace:{...trace,...patch}}};
   assert.equal(fileFailureData(err).joons_trace,undefined);
 }
 const stored={...trace,audit_recorded:false};
 assert.equal(fileFailureData({code:-32602,message,data:{joons_trace:stored}}).joons_trace.audit_recorded,false);
});

test("site recommendations exclude GitHub title conflicts without renumbering upstream results",()=>{
  const raw_body=JSON.stringify({results:[
    {url:"https://github.com/example/wrong",title:"GitHub - example/right"},
    {url:"https://github.com/example/right",title:"GitHub - example/right"},
    {engine:"google",url:"http:///url?q=opaque",title:"GitHub - other/project"}
  ]});
  const data={ok:true,raw_body,lexical_match:{indices:[0,2,1],top_matches:[{index:0},{index:1},{index:2}]},
    link_recovery:{links:[{index:2,url:"https://github.com/other/different"}]},
    source_checks:{github_title_conflicts:[0,2,0,"1",null,4,-1,0.5]},
    engine_status:{engines:[{name:"bing",count:2}]}};
  for(const result of [{structuredContent:data},{content:[{type:"text",text:JSON.stringify(data)},image]}]){
    const got=searchFeedback("search.web",{query:"site:github.com glimmer"},result);
    const out=got.structuredContent??JSON.parse(got.content[0].text);
    assert.deepEqual(out.recommended_results.map(r=>r.index),[1]);
    assert.equal(out.site_matches.top_matches[0].original_rank,2);
    assert.deepEqual(out.lexical_match.top_matches,[{index:1,url:"https://github.com/example/right"}]);
    assert.equal(out.raw_body,raw_body);
    assert.deepEqual(out.lexical_match.indices,[0,2,1]);
    assert.deepEqual(out.source_checks,data.source_checks);
    assert.deepEqual(out.engine_status,data.engine_status);
    assert.equal(out.destination_urls[0],"https://github.com/example/wrong");
    assert.equal(out.destination_urls[2],"https://github.com/other/different");
    if(result.content)assert.strictEqual(got.content[1],image);
  }
  assert.equal(data.lexical_match.top_matches.length,3);
});

test("visible offsets and upstream ranks survive site and court previews", () => {
  const rows=[{title:"예시상사 수원회생법원 파산",url:"https://www.example.org/a"},
    {title:"수원회생법원",url:"https://b.example.org/b"}];
  const run=(query,indices,count=9)=>{
    const d={ok:true,raw_body:JSON.stringify({results:rows}),upstream_result_count:count,
      result_quality:{original_indices:indices}};
    const out=searchFeedback("search.web",{query},{structuredContent:d,
      content:[{type:"text",text:JSON.stringify(d)}]});
    assert.deepEqual(JSON.parse(out.content[0].text), out.structuredContent);
    return out.structuredContent;
  };
  for(const query of ["site:example.org","예시상사 수원회생법원 파산 site:example.org"]){
    const out=run(query,[3,7]);
    assert.deepEqual(out.site_matches.top_matches.map(x=>[x.index,x.original_rank]),[[0,4],[1,8]]);
    assert.deepEqual(out.recommended_results.map(x=>[x.index,x.original_rank]),[[0,4],[1,8]]);
    for(const bad of [null,[],[7],[7,3],[3,3],[3,10],["3",7],[3.1,7],[-1,7]]){
      assert.deepEqual(run(query,bad).recommended_results.map(x=>x.original_rank),[1,2]);
    }
  }
});
