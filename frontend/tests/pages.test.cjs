// Render each route's initial JSX with actual React and React Router. No browser or network.
process.env.NODE_ENV = "production";
const {test}=require("node:test");
const assert=require("node:assert/strict");
const ts=require("typescript");
const fs=require("node:fs");
const React=require("react");
const {renderToStaticMarkup}=require("react-dom/server");
const {MemoryRouter}=require("react-router-dom");
function compile(mod,file){
  const text=fs.readFileSync(file,"utf8").replace("import.meta.env.VITE_API_BASE_URL",'""');
  mod._compile(ts.transpileModule(text,{fileName:file,compilerOptions:{
    jsx:ts.JsxEmit.React, target:ts.ScriptTarget.ES2022, module:ts.ModuleKind.CommonJS,esModuleInterop:true
  }}).outputText,file);
}
require.extensions[".ts"]=compile;
require.extensions[".tsx"]=compile;
const {AppShell}=require("../src/components/AppShell");
for(const name of ["Landing","Dashboard","Scanner","Intelligence","ScanResults","FindingDetail","Reports","Settings"]){
 test(name+" renders its initial route",()=>{
  const Page=require("../src/pages/"+name+"Page")[name+"Page"];
  const html=renderToStaticMarkup(React.createElement(MemoryRouter,null,
    React.createElement(AppShell,null,React.createElement(Page))));
  assert.match(html,/Review workspace/);
  assert.match(html,/(Loading|Repository Scanner|RepoCooked)/);
  assert.doesNotMatch(html,/\bNaN\b|undefined\//);
 });
}

function populated(name, states) {
  const original = React.useState;
  try {
    React.useState = init => states.length ? [states.shift(),()=>{}] : original(init);
    const Page = require("../src/pages/"+name+"Page")[name+"Page"];
    return renderToStaticMarkup(React.createElement(MemoryRouter,null,React.createElement(Page)));
  } finally {
    React.useState = original;
  }
}
test("benchmark renders measured rates and unavailable tools separately",()=>{
  const status={usage:{},analyzers:[],privacy_policy:{},limits:{},future_integrations:[],
    benchmark:{suite:"fixture",generated:"2026-01-01",rows:[
      {tool:"example",status:"completed",cases:[],precision:.625,fpr:0,seconds:1},
      {tool:"absent",status:"unavailable",seconds:0}
    ]}};
  const html=populated("Settings",[status,false,null]);
  assert.match(html,/62.5%/);
  assert.match(html,/0.0%/);
  assert.match(html,/absent · unavailable/);
});
test("intelligence renders vendor files separately",()=>{
  const detail={id:"one",intelligence_summary:{
    source_groups:{third_party:{files:1,parsed:0,loc:0,complexity:0,findings:1}},
    file_origins:{"vendor/library.js":{kind:"third_party",reason:"Vendor directory"}}
  }};
  const html=populated("Intelligence",[[detail],"one",detail,false,null]);
  assert.match(html,/vendor\/library.js/);
  assert.match(html,/third party/);
});

test("home uses RepoCooked branding and working destinations",()=>{
 const html=populated("Landing",[]);
 assert.match(html,/cooked/);
 for(const url of ["/scanner","/scanner#samples","/dashboard","/reports","/intelligence"])assert.ok(html.includes('href="'+url+'"'));
});
test("dashboard handles an empty workspace",()=>{
 const html=populated("Dashboard",[{repository_health:[],recent_scans:[],severity_distribution:{},total_scans:0,completed_scans:0,total_repositories:0,total_findings:0,high_findings:0,critical_findings:0},false,null]);
 assert.match(html,/Browse examples/);
 assert.doesNotMatch(html,/NaN|Infinity/);
});
test("reports filter and retain partial coverage labels",()=>{
 const row={repository_owner:"sample",repository_name:"store",id:"abc",branch:"main",progress_stage:"partial coverage",overall_risk_score:.5};
 const page=q=>populated("Reports",[q,[row],"",false]);
 assert.match(page("MAIN"),/Partial coverage/);
 assert.match(page("missing"),/No reports match/);
});
test("scanner includes all six choices without starting a scan",()=>{
 const html=populated("Scanner",[]);
 assert.equal((html.match(/data-tool=/g)||[]).length,6);
 assert.match(html,/id="repo-url"/);
 assert.match(html,/type="submit" disabled/);
});
test("results display the specific partial check",()=>{
 const scan={id:"example",analyzer_statuses:[{status:"partial",display_name:"Semgrep",name:"semgrep",duration_seconds:.3,message:"File skipped during parsing",findings_count:0}]};
 const html=populated("ScanResults",[scan,{findings:[],total:0,filtered_total:0,severity_counts:{}},"all","all","",undefined,false,null]);
 assert.match(html,/File skipped during parsing/);
 assert.match(html,/Incomplete coverage/);
});
