import test from "node:test";
import assert from "node:assert/strict";
import {resolve} from "node:path";
import {pathToFileURL} from "node:url";

const web=process.argv[2] && await import(pathToFileURL(resolve(process.argv[2])));
const page=(name,count,limit,offset,size=3)=>{
  const data={total:count,returned:count,truncated:false,
    stdout:JSON.stringify(Array.from({length:count},(_,i)=>({id:i,label:"검".repeat(size)})))};
  const result={structuredContent:data,content:[{type:"text",text:JSON.stringify(data)}]};
  const out=web.normalizeToolResult(name,{limit,offset},result,limit);
  const text=JSON.parse(out.content[0].text);
  assert.deepEqual(text,out.structuredContent);
  assert.equal(data.returned,count);
  assert.equal(text.returned,JSON.parse(text.stdout).length);
  assert.equal(text.returned,text.returned_count);
  assert.equal(text.total,count);
  assert.equal(text.total_count,count);
  return text;
};
if(web){
  test("Omnisearch returned counts the current page, including its last and empty slices",()=>{
    for(const [n,offset,want,more] of [[50,0,5,5],[50,5,5,10],[50,49,1,null],[5,5,0,null],[0,0,0,null]]){
      const p=page("notes.search_omnisearch",n,5,offset);
      assert.equal(p.returned,want);
      assert.equal(p.next_offset,more);
      assert.equal(p.truncated,more!==null);
      assert.equal(p.provider_limit_reached,n>=50);
    }
  });
  test("both plugin paths update returned again after the byte cap",()=>{
    for(const name of ["notes.search_rest","notes.search_omnisearch"]){
      const p=page(name,50,50,0,980);
      assert.ok(p.returned<50 && p.returned>0);assert.ok(p.truncated);
      if(name==="notes.search_omnisearch")assert.equal(p.next_offset,p.returned);
      assert.ok(Buffer.byteLength(JSON.stringify(p))<=65536);
    }
  });
  test("Omnisearch makes the window and provider boundary explicit",()=>{
    const t=web.enrichCatalog({tools:[{name:"notes.search_omnisearch",description:"Window."}]}).tools[0];
    for(const term of ["returned","truncated","provider_limit_reached","next_offset"])assert.ok(t.description.includes(term),term);
  });
  test("the menu cannot assert all hosts lack a program or duplicate an upstream restriction",()=>{
    const programs=["download.gallery_dl","screen.maim","screen.xcap","archive.archivebox","search.one_search"];
    const tools=[...programs.map(name=>({name,description:"Used locally; a missing program returns PROGRAM_NOT_FOUND."})),
      ...["search.apify_result","search.apify_credits"].map(name=>({name,description:"Other hosts return SEATTLE_ONLY."}))];
    const result=web.enrichCatalog({tools});
    for(const t of result.tools){
      assert.doesNotMatch(t.description,/not installed on current targets|unconfigured on current targets|executable not installed on other targets/i);
      if(t.name.startsWith("screen."))assert.match(t.description,/exec\.which/);
      for(const code of ["EXECUTABLE_NOT_FOUND","NOT_CONFIGURED","SEATTLE_ONLY"])
        assert.ok(t.description.split(code).length<=2,t.name+" repeats "+code);
    }
    assert.deepEqual(web.enrichCatalog(result),result);
  });
}
