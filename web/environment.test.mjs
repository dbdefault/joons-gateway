import test from 'node:test';
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
import * as f from './feedback.mjs';

const adapter = process.argv[2] ? await import(pathToFileURL(resolve(process.argv[2]))) : null;
const marker = 'fixture-private-value';
const masked = '[REDACTED]';
const pc = 'JOONS-BRAIN';
const wrap = d => ({content:[{type:'text',text:JSON.stringify(d)},{type:'text',text:marker}],
  structuredContent:d, _meta:{unused:marker},isError:false});
function read(args,input) {
  const prior=structuredClone(input);
  const r=adapter ? adapter.normalizeToolResult('exec.env',args,input) : f.environmentResult(args,input);
  assert.deepEqual(input,prior);
  assert.ok(!JSON.stringify(r).includes(marker), 'private fixture found outside an allowed channel');
  assert.equal(r.content.length,1);
  assert.deepEqual(JSON.parse(r.content[0].text),r.structuredContent);
  return r;
}

test('bulk results preserve presence and never serialize environment values',()=>{
  const variables={Example_Credential:marker,OTHER:marker,OS:'Windows_NT',EMPTY:'',PATH:marker};
  const r=read({},wrap({variables,executed_on:pc,extra:marker})).structuredContent;
  assert.equal(r.executed_on,pc);
  assert.deepEqual(Object.keys(r.variables).sort(),Object.keys(variables).sort());
  assert.ok(Object.values(r.variables).every(v=>v===masked));
  assert.equal(r.redacted,true);
});
test('named sensitive and unknown variables are masked irrespective of case',()=>{
  for(const name of ['lower_api_key','ExAmPle_TokEn','ACCESS_SECRET','OTHER','PATH','Home','constructor']) {
    const r=read({name},wrap({name,present:true,value:marker,executed_on:pc}));
    assert.equal(r.isError,false);
    assert.equal(r.structuredContent.value,masked);
    assert.equal(r.structuredContent.redacted,true);
    assert.equal(r.structuredContent.present,true);
  }
});
test('missing names remain absent',()=>{
  const name='NOT_DEFINED';
  const r=read({name},wrap({name,present:false,value:null})).structuredContent;
  assert.equal(r.present,false);
  assert.equal(r.value,null);
});
test('only explicitly requested bounded system attributes can return values',()=>{
  for(const [name,value] of [['OS','Windows_NT'],['PROCESSOR_ARCHITECTURE','AMD64'],['NUMBER_OF_PROCESSORS','16']]){
    const d=read({name},wrap({name,present:true,value})).structuredContent;
    assert.equal(d.value,value);
    assert.equal(read({name},wrap({name,present:true,value:marker})).structuredContent.value,masked);
  }
});
test('ignore hidden copies, extra blocks and malformed names in old text replies',()=>{
  const variables=JSON.parse('{"__proto__":"x","line\\nbreak":"x","NORMAL":"x"}');
  const r=read({},{content:[{type:'text',text:JSON.stringify({variables})}],debug:marker});
  assert.equal(r.structuredContent.variables.NORMAL,masked);
  assert.equal(Object.hasOwn(r.structuredContent.variables,'line\nbreak'),false);
  assert.equal(Object.getPrototypeOf(r.structuredContent.variables),Object.prototype);
});
test('malformed results fail closed, even with an otherwise successful status',()=>{
  for(const d of [{ok:true},null,{variables:null},{variables:[marker]},{variables:marker}])
    assert.equal(read({},wrap(d)).isError,true);
  assert.equal(read({name:'OS'},wrap({name:'OTHER',present:true,value:marker})).isError,true);
  assert.equal(read({}, {content:[{type:'text',text:marker}]}).isError,true);
});
test('a denied or failed lookup never relays upstream details containing environment data',()=>{
  for(const code of ['PERMISSION_DENIED','INVALID_ARGUMENTS','TIMEOUT']){
    const r=read({}, {...wrap({error_code:code,message:marker,ok:false}),isError:true});
    assert.equal(r.isError,true);
    assert.equal(r.structuredContent.error_code,code);
  }
});
test('actual timeout takes precedence over the shell exit code and retains output',()=>{
  for (const exit_code of [null,0,1]) {
    const input=wrap({timed_out:true,exit_code,stdout:'partial',stderr:'',timeout_ms:10});
    const first=adapter ? adapter.normalizeToolResult('exec.run',{},input) : input;
    const out=f.formatFailure(f.searchFeedback('exec.run',{},first));
    assert.equal(out.isError,true);
    assert.equal(out.structuredContent.ok,false);
    assert.equal(out.structuredContent.reason_code,'TIMEOUT');
    assert.equal(out.structuredContent.stdout,'partial');
    assert.equal(out.structuredContent.exit_code,exit_code);
    assert.equal(out.structuredContent.timed_out,true);
  }
});
test('successful commands and unrelated tools keep their original semantics',()=>{
  const d=wrap({timed_out:false,exit_code:0,stdout:'ok',stderr:''});
  assert.equal(f.searchFeedback('exec.run',{},d),d);
  assert.equal(f.searchFeedback('exec.which',{},d),d);
});
if(adapter) test('the live environment menu explains masking and preserves approval metadata',()=>{
  const catalog={tools:[{name:'exec.env',description:'Environment.',annotations:{readOnlyHint:false,destructiveHint:true,idempotentHint:false,openWorldHint:false}}]};
  const out=adapter.enrichCatalog(catalog);
  assert.match(out.tools[0].description,/redact/i);
  assert.deepEqual(out.tools[0].annotations,{...catalog.tools[0].annotations,destructiveHint:false,idempotentHint:true});
  assert.equal(catalog.tools[0].annotations.destructiveHint,true);
  assert.match(out.tools[0].description,/approval/i);
  assert.deepEqual(adapter.enrichCatalog(out),out);
});
