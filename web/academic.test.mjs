import assert from "node:assert/strict";
import {test} from "node:test";
import {pathToFileURL} from "node:url";
import {resolve} from "node:path";
import {searchFeedback} from "./feedback.mjs";

const adapter = process.argv[2] ? await import(pathToFileURL(resolve(process.argv[2]))) : null;
const doi = "10.18653/v1/N19-1423";
const other = "10.1016/0045-6535(81)90015-1";
const title = "BERT: Pre-training of Deep Bidirectional Transformers for Language Understanding";
const url = "https://api.crossref.org/works/" + doi;
const work = {
  status: "ok", "message-type": "work",
  message: {DOI: doi.toLowerCase(), title: [title], author: [{family:"Devlin"}],
            published: {"date-parts":[[2019]]}, type:"proceedings-article"}
};
const markdown = (data, header="") =>
  "Title: \n\nURL Source: " + url + "\n\n" + header + "Markdown Content:\n" + JSON.stringify(data);
const response = raw_body => ({ok:true, http_status:200, raw_body, executed_on:"test"});
const wrapped = d => ({
  content:[{type:"text",text:JSON.stringify(d),annotations:{priority:0.5}},
           {type:"text",text:"additional evidence"}],
  structuredContent:d, isError:false, _meta:{trace:"test"}
});
function run(name,args,source){
  const before = structuredClone(source);
  const out = searchFeedback(name,args,source);
  assert.deepEqual(source,before);
  if (out !== source) {
    assert.equal(out.isError,source.isError);
    assert.deepEqual(out._meta,source._meta);
    assert.deepEqual(out.content[1],source.content[1]);
    assert.deepEqual(out.content[0].annotations,source.content[0].annotations);
    assert.deepEqual(JSON.parse(out.content[0].text),out.structuredContent);
    assert.deepEqual(out.structuredContent.raw_body,source.structuredContent?.raw_body);
  }
  return out;
}
function read(d, extra={}, target=url){
  const out = run("fetch.jina",{url:target},{...wrapped(d),...extra});
  return out.structuredContent.doi_check;
}

test("verified single work matches independently of DOI case",()=>{
  for (const raw of [markdown(work), JSON.stringify(work)]) {
    const c = read(response(raw));
    assert.equal(c.status,"exact_match");
    assert.equal(c.exact_match,true);
    assert.equal(c.returned_doi,work.message.DOI);
    assert.equal(c.requested_doi,doi);
    assert.match(c.hint,/author/i);
  }
});
test("the identifier in the source URL, references or title cannot verify the returned paper",()=>{
  const wrong = {...work,message:{DOI:other,title:[doi],reference:[{DOI:doi}]}};
  const c = read(response(markdown(wrong)));
  assert.equal(c.status,"mismatch");
  assert.equal(c.exact_match,false);
  assert.equal(c.returned_doi,other);
});
test("unregistered DOI and a rate limit in a successful reader response stay distinct",()=>{
  for (const [code,status] of [[404,"not_found"],[429,"rate_limited"],[503,"upstream_error"]]) {
    const d=response(markdown(work,"Warning: Target URL returned error "+code+": fixture\n\n"));
    const c=read(d);
    assert.equal(c.status,status);
    assert.equal(c.exact_match,null);
    assert.equal(c.returned_doi,undefined);
  }
});
test("HTTP and MCP failures, even with a plausible work in the body, cannot match",()=>{
  const d=response(markdown(work));
  for (const [v,extra] of [[{ok:false},{}],[{http_status:502},{}],[{http_status:404},{}],[{},{isError:true}]]) {
    const c=read({...d,...v},extra);
    assert.equal(c.status,"upstream_error");
    assert.equal(c.exact_match,null);
  }
});
test("broken, incomplete, redirected or list payloads do not establish a match",()=>{
  for (const s of [
    "Title: "+doi, markdown(work).slice(0,-6),
    markdown({...work,message:{title:[title]}}),
    markdown({...work,status:"failed"}), markdown({...work,"message-type":"work-list"}),
    markdown(work).replace(url,"https://example.org/works/"+doi),
    markdown({message:{items:[work.message]}}), markdown(work,"Warning: body may be incomplete\n")
  ]) assert.equal(read(response(s)).status,"unverified");
  for (const field of ["empty","partial","truncated"]) {
    assert.equal(read({...response(markdown(work)),[field]:true}).status,"unverified");
  }
});
test("only the canonical Crossref HTTPS record endpoint is interpreted",()=>{
  const d=wrapped(response(markdown(work)));
  for (const target of ["https://example.org/works/"+doi,url+"?rows=1",url+"#wrong",
    "https://api.crossref.org.evil.example/works/"+doi,"https://api.crossref.org/works?query="+doi,
    "http://api.crossref.org/works/"+doi,"https://person@api.crossref.org/works/"+doi,
    "https://api.crossref.org/works/10.1234/%zz"])
    assert.equal(run("fetch.jina",{url:target},d),d);
});
test("a DOI keyword never promotes any candidate to an exact work",()=>{
  for (const first of [other,doi,undefined]) {
    const rows=first?[{DOI:first,title:[title]}]:[];
    const d=response({status:"ok",message:{items:rows}});
    const out=run("search.crossref",{query:doi,limit:1},wrapped(d)).structuredContent;
    assert.equal(out.ok,true);
    assert.equal(out.doi_check.status,"candidates_only");
    assert.equal(out.doi_check.exact_match,null);
    assert.equal(out.doi_check.lookup_url,url);
    assert.match(out.doi_check.hint,/fetch\.jina/);
  }
});
test("a DOI resolver URL and doi prefix receive the same guidance",()=>{
  for (const query of ["doi: "+doi, "https://doi.org/"+doi, " "+doi+" "]) {
    const c=run("search.crossref",{query},wrapped(response({}))).structuredContent.doi_check;
    assert.equal(c.lookup_url,url);
  }
});
test("ordinary title, author and mixed keyword requests remain unchanged",()=>{
  const d=wrapped(response({message:{items:[work.message]}}));
  for (const query of [title+" Devlin",doi+" Devlin",title,"10.18653/../x","10.18653/","example"])
    assert.equal(run("search.crossref",{query,limit:2},d),d);
});
test("Semantic Scholar commentary first leaves the original paper second",()=>{
  const rows=[{title:"A commentary",externalIds:{DOI:other}},
              {title,year:2019,authors:[{name:"Jacob Devlin"}],externalIds:{DOI:doi}}];
  const d=wrapped(response({data:rows}));
  const out=run("search.semantic_scholar",{query:title+" Devlin",limit:2},d);
  assert.equal(out,d);
  assert.equal(out.structuredContent.raw_body.data[1].externalIds.DOI,doi);
});
test("keep the source guide, revision and length while exposing verification instructions",()=>{
  const d={guide:"A short guide",guide_chars:13,guide_revision:"fixture",ok:true};
  const out=run("search.guide",{},wrapped(d)).structuredContent;
  assert.equal(out.guide,d.guide);
  assert.equal(out.guide_revision,d.guide_revision);
  assert.equal(out.guide_chars,d.guide_chars);
  for(const term of ["search.semantic_scholar","JOONS-SEATTLE","fetch.jina","api.crossref.org/works/","429"])
    assert.ok(out.academic_guidance.includes(term));
});
if(adapter) test("live menu example is specific to the selected service",()=>{
  const catalog={tools:["search.crossref","search.semantic_scholar","fetch.jina","search.guide"].map(name=>({name,description:"Test."}))};
  const out=adapter.enrichCatalog(catalog);
  const [cross,scholar,reader,guide]=out.tools.map(t=>t.description);
  assert.match(cross,/keyword/i);
  assert.match(cross,/fetch\.jina/);
  assert.match(scholar,/Seattle/i);
  assert.match(scholar,/first result/i);
  assert.match(reader,/doi_check/);
  assert.match(guide,/DOI/);
  assert.deepEqual(adapter.enrichCatalog(out),out);
});
test("Rust target error fields take priority over a plausible body and a reader status of 200",()=>{
  for(const [code,status] of [[404,"not_found"],[429,"rate_limited"],[500,"upstream_error"]]) {
    const d={...response(markdown(work)),ok:false,error_code:"TARGET_HTTP_ERROR",target_http_status:code};
    const out=run("fetch.jina",{url},{...wrapped(d),isError:true});
    assert.equal(out.structuredContent.doi_check.status,status);
    assert.equal(out.structuredContent.doi_check.exact_match,null);
    assert.equal(out.structuredContent.error_code,"TARGET_HTTP_ERROR");
    assert.equal(out.structuredContent.target_http_status,code);
    assert.equal(read({...response(markdown(work)),target_http_status:code}).exact_match,null);
  }
});
test("the JSON reader wrapper requires a matching origin and complete, warning-free content",()=>{
  const d={code:200,data:{url,content:JSON.stringify(work)}};
  const check=(patch)=>read(response(JSON.stringify({...d,data:{...d.data,...patch}})));
  assert.equal(check({}).status,"exact_match");
  for(const v of [{url:"https://example.org/"},{warning:"partial"},{content:"{"},{url:null}]) {
    assert.equal(check(v).exact_match,null);
  }
  assert.equal(read(response(JSON.stringify({...d,code:502}))).exact_match,null);
});
test("text-only, unrelated text and non-text blocks stay intact",()=>{
  const d=response(markdown(work));
  const only={content:[{type:"text",text:JSON.stringify(d)}]};
  const out=searchFeedback("fetch.jina",{url},only);
  assert.equal(out.structuredContent.doi_check.exact_match,true);
  assert.deepEqual(JSON.parse(out.content[0].text),out.structuredContent);
  assert.equal(out.content.length,1);
  const other={content:[{type:"text",text:"separate"},{type:"image",data:"AA==",mimeType:"image/png"}],
               structuredContent:d};
  const more=searchFeedback("fetch.jina",{url},other);
  assert.deepEqual(more.content.slice(1),other.content);
  assert.deepEqual(searchFeedback("fetch.jina",{url},more),more);
});
test("encoded paths keep DOI case while dots and unrelated parameters remain uninterpreted",()=>{
  const d=wrapped(response(markdown(work)));
  const link=url.replace("10.18653/","10.18653%2f");
  const normalized=run("fetch.jina",{url:link},d);
  assert.equal(normalized.structuredContent.doi_check.requested_doi,doi);
  for(const suffix of ["..","%2E","%2e%2e/other","x?mailto=test","x%3Fq","x%23title","x/%00"]) {
    const target="https://api.crossref.org/works/10.18653/"+suffix;
    assert.equal(run("fetch.jina",{url:target},d),d);
  }
});
