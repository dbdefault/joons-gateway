import test from 'node:test';
import assert from 'node:assert/strict';
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
import * as f from './feedback.mjs';
const adapter=process.argv[2]? await import(pathToFileURL(resolve(process.argv[2]))):null;
const invalid=(name,args)=>adapter?adapter.validateToolInput(name,args)?.structuredContent:f.providerInput(name,args);
const input=(data,failed=false,meta={})=>({structuredContent:data,isError:failed,content:[{type:'text',text:JSON.stringify(data)}],_meta:meta});
function normalized(name,args,data,failed=false,meta={}) {
  const detail=input(data,failed,meta), prior=structuredClone(detail);
  const out=adapter?adapter.normalizeToolResult(name,args,detail):f.providerResult(name,args,detail);
  assert.deepEqual(detail,prior);
  assert.deepEqual(JSON.parse(out.content[0].text),out.structuredContent);
  return out.structuredContent;
}
const req='63965037-8af8-42cb-a806-9df1c2437726';
const trace={request_id:req,requested_host:'remote',resolved_host:'remote',executed_on:'remote',
 host_os:null,phase:'response',outcome:'error',elapsed_ms:23016,dispatch_ms:23014,audit_recorded:true};
test('binary refusal keeps its typed reason across transport wrappers',()=>{
  for (const error of [
    {code:-32602,message:'invalid arguments for module \'joons-files\': BINARY_FILE: NUL byte in file'},
    {code:-32602,message:'input rejected',data:{error_code:'BINARY_FILE',reason_code:'BINARY_FILE',debug:'fixture'}},
  ]) {
    const d=adapter?adapter.toStructuredToolError('files.read',{},error).structuredContent:f.fileFailureData(error);
    assert.equal(d?.error_code,'BINARY_FILE');
    assert.match(d.hint,/mode=info/);
    assert.ok(!('debug' in d));
  }
  assert.equal(f.fileFailureData({message:'bad path: BINARY_FILE: fixture'}),null);
});
test('an unambiguous zero-duplicate message is a normal exit 11',()=>{
  const d={exit_code:11,program:'windows_czkawka_cli.exe',stdout:'Not found any duplicates.\r\n',stderr:'',truncated:false};
  const out=normalized('files.dupes',{},d);
  assert.equal(out.ok,true);
  assert.equal(out.duplicates_found,false);
  assert.equal(out.stdout,d.stdout);
  assert.equal(out.exit_code,11);
  for(const diff of [{partial:true},{stderr:'warning'},{truncated:true},{stdout:'WARNING\nNot found any duplicates.'},{stdout:'Not found any duplicates.\nCRITICAL ERROR'}])
    assert.equal(normalized('files.dupes',{},{...d,...diff}).ok,false);
});
test('du permission diagnostics do not mean an empty scan',()=>{
  const out=normalized('files.du',{}, {exit_code:0,stderr:'Did not have permissions for 1 path',stdout:'partial'});
  assert.equal(out.error_code,'PERMISSION_DENIED');
  assert.equal(out.partial,true);
  assert.ok(!normalized('files.du',{}, {exit_code:0,stdout:'Permission denied',stderr:''}).error_code);
});
test('dump without JSON distinguishes a bare HTML declaration from a page',()=>{
  const data={ok:true,status:'ok',exit_code:0,stderr:'',truncated:false};
  const args={args:['fetch','--wait-ms','1','--dump','https://example.com']};
  for (const stdout of ['','\n<!DOCTYPE html>\r\n','<!doctype html><html><head></head><body></body></html>']){
    const out=normalized('browser.lightpanda',args,{...data,stdout});
    assert.equal(out.ok,false);
    assert.equal(out.status,'error');
    assert.equal(out.error_code,'LOAD_INCOMPLETE');
    assert.ok(out.empty && out.partial);
    assert.equal(out.http_status,undefined);
  }
  for(const stdout of ['<!DOCTYPE html><main>page</main>', 'not html', '{"http_status":200}'])
    assert.ok(normalized('browser.lightpanda',args,{...data,stdout}).ok);
  assert.ok(normalized('browser.lightpanda',{args:['fetch','--help']},{...data,stdout:''}).ok);
});
test('the option location identifies the separate value or the complete inline option',()=>{
  for(const [args,index] of [[['--port','abc'],1],[['--port','-1'],1],[['--port=99999'],0],[['--port'],0],[['--port','--help'],0],[['--host','localhost','--port','1.5'],3]])
    assert.equal(invalid('browser.playwright_mcp',{args}).field,'args['+index+']');
  assert.equal(invalid('browser.lightpanda',{args:['fetch','--timezone','No/SuchZone']}).field,'args[2]');
});
test('audit filters identify the field and exact contract without widening a query',()=>{
  const accept={limit:200,request_id:req,outcome:'approval_pending',client_id:'example'};
  assert.ok(!invalid('gateway.audit',accept));
  for(const [field,bad] of [['limit',0],['limit',201],['limit',1.5],['outcome','bogus_xyz'],['request_id',req.toUpperCase()],['request_id','not-a-uuid'],['client_id',2]]) {
    const d=invalid('gateway.audit',{...accept,[field]:bad});
    assert.equal(d?.field,field);
    assert.match(d?.message,new RegExp(field));
    assert.equal(d.received,bad);
    if(adapter)assert.equal(d.joons_trace.audit_recorded,false);
  }
  const raw='only-a-fixture@somewhere.invalid/'+('z'.repeat(500));
  assert.ok(!JSON.stringify(invalid('gateway.audit',{request_id:raw})).includes('only-a-fixture'));
});
test('a failed developer process with no diagnostic keeps exit and time evidence',()=>{
  const noOutput={ok:false,program:'npx',exit_code:1,stdout:'',stderr:'',executed_on:'remote'};
  const d=normalized('developer.promptfoo',{args:['--version']},noOutput,true,{'joons/trace':trace});
  assert.equal(d.error_code,'NON_ZERO_EXIT');
  assert.match(d.message,/npx.*1.*no diagnostic/i);
  assert.deepEqual(d.joons_trace,trace);
  assert.equal(d.exit_code,1);
  assert.equal(normalized('developer.promptfoo',{}, {...noOutput,message:'Original cause',error_code:'EXECUTABLE_NOT_FOUND'},true).message,'Original cause');
});
test('DNS failure has priority over a missing article and optional driver warnings',()=>{
  const d=normalized('fetch.trafilatura',{}, {ok:false,exit_code:126,empty:true,stdout:'',stderr:'Warning: install optional extras\nNameResolutionError: Failed to resolve\nNo result for URL'},true);
  assert.equal(d.reason_code,'DNS_FAILED');
  assert.match(d.message,/DNS/);
});
test('a lost remote transport never reports an empty scan as successful',()=>{
  const d=normalized('files.dupes',{}, {ok:false,exit_code:11,stdout:'Not found any duplicates.',stderr:'',program:'czkawka_cli',error_code:'SSH_FAILED',truncated:false},true);
  assert.equal(d.ok,false);
  assert.equal(d.error_code,'SSH_FAILED');
});
