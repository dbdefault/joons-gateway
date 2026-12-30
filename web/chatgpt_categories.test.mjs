import test from "node:test";
import assert from "node:assert/strict";
import { categoryToolList, resolveCategoryCall, isCategoryTool } from "./chatgpt_categories.mjs";

const sample = { tools: [
  { name: "gateway.info", description: "status", inputSchema: { type: "object", properties: {} }, annotations: { readOnlyHint: true } },
  { name: "notes.read", description: "read", inputSchema: { type: "object", properties: { path: { type: "string" } } }, annotations: { readOnlyHint: true } },
  { name: "notes.write", description: "write", inputSchema: { type: "object", properties: {} }, annotations: { readOnlyHint: false } },
  { name: "wiki.sources", description: "sources", inputSchema: { type: "object", properties: {} }, annotations: { readOnlyHint: true } },
  { name: "browser.aside", description: "aside", inputSchema: { type: "object", properties: {} }, annotations: { readOnlyHint: false } },
  { name: "screen.grim", description: "shot", inputSchema: { type: "object", properties: {} }, annotations: { readOnlyHint: true } },
]};

test("only large categories are exposed", () => {
  const listed = categoryToolList(sample);
  assert.deepEqual(listed.tools.map(t => t.name), ["joons_gateway", "joons_obsidian", "joons_hands"]);
  assert.ok(listed.tools.every(t => !t.name.includes(".")));
});

test("category without tool lists medium categories and inner tools", () => {
  const resolved = resolveCategoryCall("joons_obsidian", {}, sample);
  assert.equal(resolved.kind, "list");
  assert.equal(resolved.result.structuredContent.total, 3);
  assert.deepEqual(Object.keys(resolved.result.structuredContent.groups), ["notes 노트", "wiki 위키"]);
});

test("category with tool resolves to the real inner tool", () => {
  const resolved = resolveCategoryCall("joons_obsidian", { tool: "notes_read", arguments: { path: "a.md" } }, sample);
  assert.deepEqual(resolved, { kind: "call", name: "notes.read", arguments: { path: "a.md" } });
});

test("Link tools retain their dedicated menu and output schema", () => {
  const catalog = { tools: [{ name: "link.devices", outputSchema: { properties: { devices: { type: "array" } } } }] };
  assert.deepEqual(categoryToolList(catalog).tools.map(t => t.name), ["joons_link"]);
  const menu = resolveCategoryCall("joons_link", {}, catalog).result.structuredContent;
  const [entry] = menu.groups["link 폰 연결"];
  assert.equal(entry.name, "link.devices");
  assert.deepEqual(entry.output, { devices: "array" });
});

test("tool from another category is rejected", () => {
  const resolved = resolveCategoryCall("joons_obsidian", { tool: "browser.aside" }, sample);
  assert.equal(resolved.kind, "error");
  assert.equal(isCategoryTool("joons_hands"), true);
  assert.equal(isCategoryTool("notes_read"), false);
});

test("validate the published category envelope before listing or dispatch", () => {
  const resolve = args => resolveCategoryCall("joons_obsidian", args, sample);
  const tool = "notes.write";
  for (const args of [null, [], "list", {tool:[tool]}, {tool:0}, {tool:null}, {tool:false},
    {tool,arguments:null}, {tool,arguments:[]}, {arguments:"invalid"}, {tool,path:"ignored"}, {tools:tool}]) {
    const {kind, result} = resolve(args);
    assert.equal(kind, "error", JSON.stringify(args));
    assert.equal(result.isError, true);
    assert.equal(result.structuredContent.reason_code, "INVALID_ARGUMENT");
    assert.deepEqual(JSON.parse(result.content[0].text), result.structuredContent);
  }
  for (const args of [undefined, {}, {tool:"  "}, {arguments:{}}]) assert.equal(resolve(args).kind, "list");
  assert.deepEqual(resolve({tool}), {kind:"call", name:tool, arguments:{}});
  const nested = {tool:"notes_write",arguments:{path:"note.md",content:""}};
  assert.deepEqual(resolve(nested), {kind:"call",name:tool,arguments:nested.arguments});
});

test("unavailable executor is marked and args are compact", () => {
  const availability = { "browser.aside": { available: false, reason: "aside not installed on Seattle" } };
  const listed = categoryToolList(sample, availability);
  assert.match(listed.tools.find(t => t.name === "joons_hands").description, /unavailable/);
  const resolved = resolveCategoryCall("joons_hands", {}, sample, availability);
  assert.equal(resolved.result.structuredContent.unavailable, 1);
  const tools = Object.values(resolved.result.structuredContent.groups).flat();
  const aside = tools.find(t => t.name === "browser.aside");
  assert.equal(aside.available, false);
  assert.match(aside.unavailable_reason, /aside/);
  assert.equal(aside.input_schema, undefined);
  assert.deepEqual(aside.args, {});
  const grim = tools.find(t => t.name === "screen.grim");
  assert.equal(grim.available, undefined);
});

test("compact args keep type, enum and required", () => {
  const tools = { tools: [{ name: "exec.run", description: "run",
    inputSchema: { type: "object", properties: { command: { type: "string", description: "x" },
      target_pc: { type: "string", enum: ["JOONS-BRAIN", "JOONS-SEATTLE"] } }, required: ["command"] },
    annotations: { readOnlyHint: false } }] };
  const resolved = resolveCategoryCall("joons_exec", {}, tools);
  const entry = Object.values(resolved.result.structuredContent.groups).flat()[0];
  assert.deepEqual(entry.args, { command: "string", target_pc: "string:JOONS-BRAIN|JOONS-SEATTLE" });
  assert.deepEqual(entry.required, ["command"]);
});

test("show selectors in oneOf input without marking host id globally required", () => {
  const inputSchema = { oneOf: [
    { properties: { scope: { const: "local" } } },
    { properties: { scope: { const: "host" }, id: { type: "string" } }, required: ["id"] },
    { properties: { scope: { const: "fleet" } } },
  ] };
  const listing = resolveCategoryCall("joons_check", {}, { tools: [{ name: "check.status", inputSchema }] });
  const [entry] = Object.values(listing.result.structuredContent.groups).flat();
  assert.deepEqual(entry.args, { scope: "string:local|host|fleet", id: "string" });
  assert.equal(entry.required, undefined);
});

const live={tools:["gateway.info","gateway.audit","exec.run","link.status","vpn.status"].map(name=>({name}))};
test("native groups and cached GPT Gateway route the same authorized tool",()=>{
 assert.deepEqual(categoryToolList(live).tools.map(t=>t.name).sort(),["joons_exec","joons_gateway","joons_link","joons_vpn"]);
 for(const tool of ["exec.run","link.status","vpn.status"]){
  const category="joons_"+tool.split(".")[0];
  assert.ok(isCategoryTool(category));
  const r=resolveCategoryCall(category,{tool},live);
  assert.equal(r.name,tool);
  assert.deepEqual(resolveCategoryCall("joons_gateway",{tool},live),r);
  assert.equal(resolveCategoryCall("joons_gateway",{tool},sample).kind,"error");
 }
 assert.equal(resolveCategoryCall("joons_gateway",{tool:"notes.write"},sample).kind,"error");
});
test("audit filters fail closed",()=>{
 for (const args of [{limit:0},{limit:201},{limit:"2"},{outcome:"bad"},{tool:"bad"}])
 assert.equal(resolveCategoryCall("joons_gateway",{tool:"gateway.audit",arguments:args},live).kind,"error");
 assert.equal(resolveCategoryCall("joons_gateway",{tool:"gateway.audit",arguments:{limit:200,outcome:"ok"}},live).kind,"call");
});

test("explain preserved MCP errors on every GPT category", () => {
 const {tools} = categoryToolList(sample);
 assert.ok(tools.length);
 for (const tool of tools) assert.match(tool.description, /reason_code.*display_error/);
});

test("guidance corrects PDF and cursor descriptions without changing routing", () => {
  for (const [name, description, expected] of [
    ["fetch.extract", "PDF bytes return UNSUPPORTED_MEDIA_TYPE and source_url.", /Poppler/],
    ["notes.search_rg", "When truncated, pass next_offset back as offset with the same query and folder.", /nonempty string/],
    ["vpn.exit", "Exit", /Does not disconnect/],
    ["check.status", "Get status", /id from check.list/],
    ["gateway.modules", "Modules", /last_error/],
    ["phone.app_install", "Install", /APK path/],
    ["developer.deny", "Check", /caches/]
  ]) {
    const data = {tools: [{name,description}]};
    const category=categoryToolList(data).tools.find(t => {
       const r=resolveCategoryCall(t.name,{},data);
       return JSON.stringify(r.result?.structuredContent?.groups||{}).includes(name);
    });
    assert.ok(category,name);
    const result=resolveCategoryCall(category.name,{},data).result.structuredContent;
    assert.match(Object.values(result.groups).flat()[0].description,expected);
    assert.equal(data.tools[0].description,description);
  }
});
test("category hints preserve argument and permission fields",()=>{
  const tools=["release.info","fetch.extract","search.web","search.searxng_global","search.searxng_cn","files.search","notes.list","notes.read","files.list","phone.scrcpy","files.read","notes.write"].map(name=>({...sample.tools[0],name}));
  const cats=categoryToolList({tools}).tools;
  assert.match(cats.find(c=>c.name==="joons_release").description,/CLI/);
  const entries=cats.flatMap(c=>Object.values(resolveCategoryCall(c.name,{}, {tools}).result.structuredContent.groups).flat());
  for(const [name,word] of Object.entries({"fetch.extract":"HTTP_404","files.list":"entries","files.read":"encoding_lossy","search.web":"fallback=deny","search.searxng_global":"Verify dates","search.searxng_cn":"Verify dates","files.search":"every line","phone.scrcpy":"--serial","notes.list":"relative_path","notes.read":"#heading","notes.write":"written_bytes_verified"})){
    const e=entries.find(t=>t.name===name);
    assert.ok(e?.description.includes(word),name);
    if (name === "search.web" || name === "fetch.extract") {
      assert.match(e.description, /fallback=deny/);
      assert.doesNotMatch(e.description, /A time filter requests/);
    }
    if (name === "notes.write") {
      assert.match(e.description, /executed_on, vault, path, written_bytes_verified and verify_state/);
      assert.doesNotMatch(e.description, /absolute_path/);
    }
    assert.equal(e.read_only,true);
    assert.deepEqual(e.args,{});
  }
});

test("gateway description tracks only visible tools including compatibility groups",()=>{
 for (const names of [["gateway.info"],["gateway.info","exec.run","link.diagnose","vpn.status","files.read"]]){
  const data={tools:names.map(name=>({name}))};
  const gateway=categoryToolList(data).tools.find(t=>t.name==="joons_gateway");
  const count=resolveCategoryCall("joons_gateway",{},data).result.structuredContent.total;
  assert.equal(count,names.length===1?1:4);
  assert.match(gateway.description, /total/);
  assert.doesNotMatch(gateway.description, /안쪽 도구 \d+개/);
  assert.equal(gateway.description.includes("exec command"),names.length>1);
 }
 assert.deepEqual(categoryToolList({tools:[{name:"exec.run"}]}).tools.map(t=>t.name),["joons_exec"]);
});
test("explicit false availability survives compact menu generation",()=>{
 const data={tools:[{name:"link.diagnose"}]};
 const listing=resolveCategoryCall("joons_gateway",{},data,{"link.diagnose":false});
 const entry=Object.values(listing.result.structuredContent.groups).flat()[0];
 assert.equal(entry.available,false);
 assert.doesNotMatch(entry.unavailable_reason,/Seattle/i);
 assert.match(entry.description,/relay_health.http_status/);
});
test("show explicit commands and distinguish timeouts and zero matches",()=>{
 for(const [category,name,part] of [
   ["joons_developer","developer.deny",'["check"]'],
   ["joons_developer","developer.nextest",'["run","--locked"]'],
   ["joons_phone","phone.maestro","60 seconds"],
   ["joons_files","files.find","empty stdout"],
   ["joons_files","files.search","distinct files"]
 ]){
   const input={tools:[{name,inputSchema:{type:'object',properties:{}}}]};
   const entry=Object.values(resolveCategoryCall(category,{},input).result.structuredContent.groups).flat()[0];
   assert.ok(entry.description.includes(part), name);
   assert.deepEqual(entry.args,{});
 }
});

test("read catalog shows optional loss separately from truncation", () => {
  const data = {tools: [{name:"files.read", outputSchema:{properties:{
    encoding_lossy:{type:"boolean"}, truncated:{type:"boolean"}
  }}}]};
  const menu = resolveCategoryCall("joons_files", {}, data).result.structuredContent;
  const entry = Object.values(menu.groups).flat()[0];
  assert.deepEqual(entry.output, {encoding_lossy:"boolean", truncated:"boolean"});
  assert.match(entry.description, /mode=info/);
  assert.match(entry.description, /omitted/i);
});

test("status history and deployment inventory describe their evidence limits", () => {
  for (const [category, name, words] of [
    ["joons_check", "check.status", ["host_history[].last_success_at", "content", "results[].state"]],
    ["joons_deploy", "deploy.versions", ["active_receipt", "active_commit", "module name"]]
  ]) {
    const data = {tools:[{name}]};
    const menu = resolveCategoryCall(category, {}, data).result.structuredContent;
    const entry = Object.values(menu.groups).flat()[0];
    for (const word of words) assert.ok(entry.description.includes(word), word);
  }
});

test("link status explains default selection once and retains exact device guidance", () => {
  for (const description of ["Status.", "Without a marked default the first registered phone is selected."]) {
    const data = {tools:[{name:"link.status",description,annotations:{readOnlyHint:true}}]};
    const menu = resolveCategoryCall("joons_gateway", {}, data).result.structuredContent;
    const entry = Object.values(menu.groups).flat()[0];
    assert.equal(entry.description.match(/first registered/g)?.length, 1);
    assert.match(entry.description, /exact name or ID/);
    assert.equal(entry.read_only, true);
  }
});

test("surface decoding, exit-zone and search evidence without duplicate history", () => {
  for (const [category,name,word] of [
    ["joons_obsidian","notes.read","encoding_lossy"],
    ["joons_check","check.ip","zone=unknown"],
    ["joons_search","search.openserp","limit_truncated"],
    ["joons_search","search.searxng_global","frankfurt"],
    ["joons_search","search.searxng_cn","elapsed_ms"],
    ["joons_files","files.trash","exit_code"],
    ["joons_check","check.status","host_history[].last_success_at"]
  ]) {
    const description = name === "check.status" ? word : "";
    const menu = resolveCategoryCall(category, {}, {tools:[{name,description}]}).result.structuredContent;
    const entry = Object.values(menu.groups).flat()[0];
    assert.equal(entry.description.split(word).length,2,name);
  }
});

test("selection hints preserve search scope and inventory semantics", () => {
  for (const [category, name, description, phrase] of [
    ["joons_obsidian","notes.search_rg","Only .md notes are searched.",".md notes"],
    ["joons_obsidian","notes.search_rg","Search the vault.",".md notes"],
    ["joons_search","search.web","Routed search.","min_results"],
    ["joons_search","search.searxng_global","region selects the instance.","region selects"],
    ["joons_deploy","deploy.versions","The module filter selects eligible targets.","approved_modules"],
    ["joons_deploy","deploy.versions","Filter by approved_modules.","approved_modules"]
  ]) {
    const menu = resolveCategoryCall(category, {}, {tools:[{name,description}]}).result.structuredContent;
    const entry = Object.values(menu.groups).flat()[0];
    assert.equal(entry.description.split(phrase).length, 2, name);
    assert.doesNotMatch(entry.description, /eligible (targets|hosts)/);
    if (name === "deploy.versions") assert.match(entry.description, /active_receipt/);
  }
});

test("cached category descriptions point to live counts and explain availability scope", () => {
  const tools = ["gateway.info", "exec.run", "link.status", "vpn.status",
    "developer.guide", "notes.list", "search.guide", "other.test"].map(name => ({name}));
  const availability = {"developer.guide": false};
  for (const category of categoryToolList({tools}, availability).tools) {
    assert.doesNotMatch(category.description, /\d+개/);
    assert.match(category.description, /total/);
    const {structuredContent: menu} = resolveCategoryCall(category.name, {}, {tools}, availability).result;
    assert.equal(menu.total, Object.values(menu.groups).flat().length);
    assert.equal(menu.unavailable, category.name === "joons_developer" ? 1 : 0);
    assert.match(menu.guide, /시애틀/);
    assert.match(menu.guide, /자동.*시도하지/);
    if (category.name === "joons_gateway") {
      assert.equal(menu.total, 4);
      for (const name of ["exec", "link", "vpn"]) assert.ok(category.description.includes(name));
    }
  }
});

test("only the literal local id is reserved for check calls", () => {
  for (const name of ["check.status", "check.ip"]) {
    const menu = resolveCategoryCall("joons_check", {}, {tools:[{name}]}).result.structuredContent;
    const {description} = Object.values(menu.groups).flat()[0];
    assert.doesNotMatch(description, /non-local id/);
    assert.match(description, /literal id local is reserved/);
    assert.match(description, /scope=local without id/);
  }
});

for (const [category, name, hint] of [
  ["joons_check", "check.status", /SSH/],
  ["joons_search", "search.web", /site_matches\.top_matches/],
]) {
  test(`${name} category distinguishes evidence from broader results`, () => {
    const sample = {tools: [{name, inputSchema: {type: "object", properties: {}}}]};
    const {groups} = resolveCategoryCall(category, {}, sample).result.structuredContent;
    const tool = Object.values(groups).flat().find(t => t.name === name);
    assert.match(tool.description, hint);
  });
}

const paths = " Target path examples: workstation: Windows D:\\; server: Linux /.";
function fileTool(name, suffix = paths, hosts = ["workstation", "server"]) {
  return { name, description: "Get user approval before mode=compress. target_pc selects the PC (default server)." + suffix,
    inputSchema: { properties: { path: { type: "string" }, target_pc: { type: "string", enum: hosts } }, required: ["path"] },
    annotations: { readOnlyHint: false } };
}

test("Files shares only identical terminal path examples in both list representations", () => {
  const tools = [fileTool("files.archive"), fileTool("files.replace")];
  const original = structuredClone(tools);
  const { result } = resolveCategoryCall("joons_files", {}, { tools }, { "files.replace": false });
  const menu = result.structuredContent;
  assert.deepEqual(JSON.parse(result.content[0].text), menu);
  assert.ok(menu.guide.endsWith(paths));
  assert.equal(menu.unavailable, 1);
  const entries = Object.values(menu.groups).flat();
  assert.equal(entries.length, 2);
  assert.equal(entries[1].available, false);
  for (const entry of entries) {
    assert.equal(entry.description, tools[0].description.slice(0, -paths.length));
    assert.equal(entry.read_only, false);
    assert.deepEqual(entry.args, { path: "string", target_pc: "string:workstation|server" });
    assert.deepEqual(entry.required, ["path"]);
  }
  assert.deepEqual(tools, original);
  assert.deepEqual(resolveCategoryCall("joons_files", { tool: "files.archive", arguments: {mode:"list"} }, { tools }),
    { kind: "call", name: "files.archive", arguments: {mode:"list"} });
});

test("single, partial, different, unfamiliar or non-Files examples stay on each tool", () => {
  const a = fileTool("files.archive");
  const b = fileTool("files.copy");
  const custom = paths + " Confirm the destination.";
  for (const tools of [
    [a], [a, fileTool("files.copy", "")], [a, fileTool("files.copy", paths.replace("D:", "E:"))],
    [a, fileTool("files.copy", paths, ["server"])],
    [a, fileTool("files.copy", paths, ["server","workstation"])],
    [a, { ...b, inputSchema: {} }],
    [fileTool("files.archive", custom), fileTool("files.copy", custom)],
    [fileTool("files.archive", paths.replace("Linux", "Other")), fileTool("files.copy", paths.replace("Linux", "Other"))],
    [fileTool("exec.run"), fileTool("exec.info")],
  ]) {
    const category = tools[0].name.startsWith("files.") ? "joons_files" : "joons_exec";
    const menu = resolveCategoryCall(category, {}, {tools}).result.structuredContent;
    assert.ok(!menu.guide.includes("Target path examples"));
    assert.deepEqual(Object.values(menu.groups).flat().map(t => t.description), tools.map(t => t.description));
  }
});

test("Files search keeps missing legacy hints without repeating complete guidance", () => {
  const description = "An empty regex can match every line. For the whole file use files.read. matches lists distinct files in this response. Directory searches apply default ripgrep filters for hidden, ignored and binary files. Exit 0 means matches, 1 means no matches within that scope. Check stdout and truncated. If truncated, matches may be incomplete. Narrow the path or pattern and verify returned paths on executed_on.";
  const rendered = text => Object.values(resolveCategoryCall("joons_files", {}, {
    tools:[{name:"files.search",description:text}]
  }).result.structuredContent.groups).flat()[0].description;
  assert.equal(rendered(description), description);
  assert.match(rendered("Search files."), /Exit 1 means no hits/);
  assert.match(rendered("An empty regex can match every line."), /distinct files/);
});

test("Files retains help added by the web catalog after generated roots", () => {
  const archive = " Listing entries does not test integrity. 7-Zip exit code 1 means a warning.";
  const write = " Maximum 1 MiB UTF-8 content, 2 MiB JSON body. Verify the latest version_token.";
  const tools = [fileTool("files.archive", paths + archive),
    fileTool("files.copy"), fileTool("files.write", paths + write)];
  const { result } = resolveCategoryCall("joons_files", {}, {tools});
  const { guide, groups } = result.structuredContent;
  assert.ok(guide.endsWith(paths));
  assert.deepEqual(JSON.parse(result.content[0].text), result.structuredContent);
  assert.equal(result.content[0].text.split("Target path examples").length, 2);
  const entries = Object.values(groups).flat();
  for (const [i,t] of tools.entries()) {
    assert.equal(entries[i].description, t.description.replace(paths, ""));
  }
  assert.ok(entries[0].description.endsWith(archive));
  assert.ok(entries[2].description.endsWith(write));
});

test("Menus distinguish disabled modules, skipped checks and unverified local prerequisites", () => {
  const cases = [
    ["joons_gateway","gateway.info",["modules_configured_but_down","disabled","modules[].enabled"]],
    ["joons_check","check.status",["BUDGET_EXHAUSTED","FLEET_QUEUE","unverified"]],
    ["joons_check","check.ip",["BUDGET_EXHAUSTED","unverified"]],
    ["joons_deploy","deploy.plan",["not_installed","permission","prerequisites"]],
  ];
  for (const [group,name,terms] of cases) {
    const describe = description => Object.values(resolveCategoryCall(group, {}, {
      tools:[{ name, description }]
    }).result.structuredContent.groups).flat()[0].description;
    const first = describe("Status.");
    for (const term of terms) assert.ok(first.includes(term), name + " " + term);
    assert.equal(describe(first).split(terms[0]).length, 2);
  }
});

test("A clipped Files search may contain only some of the matching paths", () => {
  const partial = "Only search output. Check truncated.";
  const result = resolveCategoryCall("joons_files", {}, {tools:[{name:"files.search",description:partial}]}).result;
  const entry = Object.values(result.structuredContent.groups).flat()[0];
  assert.match(entry.description,/truncated.*matches may be incomplete.*[Nn]arrow/);
});

test("The cached Exec guide does not guess an offline or unlisted default PC", () => {
  for (const names of [[], ["TEMP-A"], ["TEMP-A","TEMP-B"]]) {
    const field = {type:"string",enum:names};
    if (names.length > 0) field.default=names.at(-1);
    const input={tools:[{name:"exec.run",inputSchema:{type:"object",properties:{target_pc:field}}}]};
    const category=categoryToolList(input).tools[0];
    assert.match(category.description,/target_pc/);
    assert.match(category.description,/executed_on/);
    assert.doesNotMatch(category.description,/JOONS-BRAIN|TEMP-A|TEMP-B/);
  }
});

test("A client with only uncategorized tools still receives a usable schema", () => {
  const tools={tools:[{name:"custom.lookup"},{name:"custom_name"}]};
  const result=categoryToolList(tools);
  assert.deepEqual(result.tools.map(t=>t.name),["joons_other"]);
  const other=result.tools[0];
  assert.equal(other.inputSchema?.type,"object");
  assert.equal(other.inputSchema.additionalProperties,false);
  assert.equal(other.inputSchema.properties.tool.type,"string");
  assert.equal(other.annotations.readOnlyHint,false);
  const menu=resolveCategoryCall("joons_other",{},tools);
  assert.equal(menu.result.structuredContent.total,2);
  for (const {name} of tools.tools) {
    assert.deepEqual(resolveCategoryCall("joons_other",{tool:name},tools),{kind:"call",name,arguments:{}});
  }
});

test("Unrecognized categories cannot stand in for the other menu", () => {
  const tools={tools:[{name:"custom.lookup"}]};
  for(const args of [{},{tool:"custom.lookup"}]){
    const result=resolveCategoryCall("joons_typo",args,tools);
    assert.equal(result.kind,"error");
    assert.equal(result.result.structuredContent.error_code,"INVALID_ARGUMENT");
    assert.doesNotMatch(JSON.stringify(result.result),/custom.lookup/);
  }
});

test("Unavailable calls stop before dispatch, including cached categories and underscore names", () => {
  for (const [category,name] of [["joons_developer","developer.promptfoo"],["joons_link","link.status"],
      ["joons_gateway","link.status"],["joons_other","custom.lookup"]]) {
    const tools={tools:[{name:"gateway.info"},{name}]};
    const args={tool:name.replace(".","_"),arguments:{query:"private input"}};
    for(const flag of [false,{available:false,reason:"fixture unavailable"}]){
      const result=resolveCategoryCall(category,args,tools,{[name]:flag});
      assert.equal(result.kind,"error");
      assert.equal(result.result.isError,true);
      const data=result.result.structuredContent;
      assert.equal(data.reason_code,"EXECUTOR_UNAVAILABLE");
      assert.equal(data.error_code,data.reason_code);
      assert.equal(data.dispatched,false);
      assert.equal(data.tool,name);
      assert.deepEqual(JSON.parse(result.result.content[0].text),data);
      assert.doesNotMatch(JSON.stringify(data),/private input/);
      if(flag)assert.match(data.display_error,/fixture unavailable/);
    }
    for(const flag of [undefined,null,true,{available:true}]){
      assert.equal(resolveCategoryCall(category,args,tools,{[name]:flag}).kind,"call");
    }
    const absent=resolveCategoryCall(category,args,{tools:[]},{[name]:{available:false,reason:"hidden reason"}});
    assert.equal(absent.kind,"error");
    assert.doesNotMatch(JSON.stringify(absent.result),/hidden reason/);
  }
});

test("filter invocation history by exact gateway request_id",()=>{
 const request_id="d5abd316-7666-4ee7-870d-d80f3ba35bb1";
 for (const value of [undefined,null,7,{},'','%',request_id+'x','00000000-0000-0000-0000-000000000000']) {
  const out=resolveCategoryCall("joons_gateway",{tool:"gateway.audit",arguments:{request_id:value}},live);
  assert.equal(out.kind,"error");
 }
 const out=resolveCategoryCall("joons_gateway",{tool:"gateway.audit",arguments:{request_id,limit:1}},live);
 assert.equal(out.kind,"call");
 assert.equal(out.arguments.request_id,request_id);
});

test("audit category errors name the offending filter before any dispatch",()=>{
  const raw="private-fixture.example/"+("z".repeat(200));
  const accept={limit:200,request_id:"63965037-8af8-42cb-a806-9df1c2437726",outcome:"ok",client_id:"example"};
  for (const [field,value] of [["limit",0],["limit",201],["request_id","AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"],
    ["request_id",raw],["client_id",7],["tool_name",null],["outcome","unknown"]]){
    const out=resolveCategoryCall("joons_gateway",{tool:"gateway.audit",arguments:{...accept,[field]:value}},live);
    assert.equal(out.kind,"error");
    const d=out.result.structuredContent;
    assert.equal(d.error_code,"INVALID_ARGUMENT");
    assert.equal(d.field,field);
    assert.equal(d.dispatched,false);
    assert.equal(d.received,value===raw?null:value);
    assert.match(d.message,new RegExp(field));
    assert.deepEqual(JSON.parse(out.result.content[0].text),d);
    assert.ok(!JSON.stringify(out).includes("private-fixture"));
  }
});
