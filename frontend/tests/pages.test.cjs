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
  const status={usage:{},analyzers:[],privacy_policy:{},limits:{},github_app_enabled:true,
    benchmark:{suite:"fixture",generated:"2026-01-01",rows:[
      {tool:"example",status:"completed",cases:[],precision:.625,fpr:0,seconds:1},
      {tool:"absent",status:"unavailable",seconds:0}
    ]}};
  const html=populated("Settings",[status,false,null]);
  assert.match(html,/62.5%/);
  assert.doesNotMatch(html,/Planned integrations/);
  assert.match(html,/GitHub App/);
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
 assert.match(page("MAIN"),/format=sarif/);
 assert.match(page("MAIN"),/format=sbom/);
 assert.match(page("missing"),/No reports match/);
});
test("scanner includes all seven choices without starting a scan",()=>{
 const html=populated("Scanner",[]);
 assert.equal((html.match(/data-tool=/g)||[]).length,7);
 assert.match(html,/data-tool="build-policy"/);
 assert.match(html,/Public PR number/);
 assert.match(html,/id="repo-url"/);
 assert.match(html,/type="submit" disabled/);
});
test("results display the specific partial check",()=>{
 const scan={id:"example",analyzer_statuses:[{status:"partial",display_name:"Semgrep",name:"semgrep",duration_seconds:.3,message:"File skipped during parsing",findings_count:0}]};
 const html=populated("ScanResults",[scan,{findings:[],total:0,filtered_total:0,severity_counts:{}},"all","all",false,"",undefined,false,null]);
 assert.match(html,/File skipped during parsing/);
 assert.match(html,/Incomplete coverage/);
});
test("file exclusions remain visible with completed analyzers",()=>{
 const scan={id:"example",overall_risk_score:0,overall_severity:"low",intelligence_summary:{skipped_files:3,skipped_reasons:{oversized_file:3}},analyzer_statuses:[{status:"completed",display_name:"Bandit",name:"bandit",duration_seconds:.3,findings_count:0}]};
 const html=populated("ScanResults",[scan,{findings:[],total:0,filtered_total:0,severity_counts:{}},"all","all",false,"",undefined,false,null]);
 assert.match(html,/files excluded before analysis/);
 assert.match(html,/oversized file \(3\)/);
});
test("Scanner distinguishes App review from read-only public PR scans",()=>{
  const html=populated("Scanner",["",true,true,"12"]);
  assert.match(html,/PR number/);
  assert.match(html,/Scans the PR head/);
  assert.match(populated("Scanner",["",false,false,""]),/No comments are posted/);
});

test("scanner exposes incremental verification and OSV privacy notice",()=>{
 const html=populated("Scanner",[]);
 assert.match(html,/Compare reused results/);
 assert.match(html,/private package names/);
});
test("queued scans have cancellation and completed scans show comparison",()=>{
 const scan={id:"abc",analyzer_statuses:[],overall_risk_score:0,status:"queued"};
 const render=()=>populated("ScanResults",[scan,{findings:[],total:0,filtered_total:0,severity_counts:{}},"all","all",false,"",undefined,false,null]);
 assert.match(render(),/Cancel scan/);
 scan.status="completed";
 scan.intelligence_summary={incremental:{mode:"verify",baseline:"older",added:1,deleted:2,unchanged:3,modified:4,tools:{ruff:{verified:true,reused_findings:3}}}};
 assert.match(render(),/matched full scan/);
 assert.doesNotMatch(render(),/Cancel scan/);
});
test("intelligence keeps hook count stable across loading and loaded renders",()=>{
 const source=fs.readFileSync("src/pages/IntelligencePage.tsx","utf8");
 assert.ok(source.lastIndexOf("= useState")<source.indexOf("if (loading) return"));
});

test("risk history uses completed records only",()=>{
 const history=[{id:"1",repository_name:"lib",status:"completed",overall_risk_score:0.47,created_at:"2026-01-02",progress_stage:"Completed",overall_severity:"medium"},{id:"2",repository_name:"second",status:"failed",overall_risk_score:0.99,created_at:"2026-01-03",progress_stage:"Failed"}];
 const html=populated("Dashboard",[{repository_health:[],recent_scans:history,severity_distribution:{},language_distribution:[],average_risk_score:0.47,total_scans:2,completed_scans:1,total_repositories:1,total_findings:1,high_findings:0,critical_findings:0},false,null]);
 assert.match(html,/Risk history/);
 assert.match(html,/width:47%/);
 assert.doesNotMatch(html,/width:99%/);
});

test("scanner offers three independent profiles",()=>{
 const html=populated("Scanner",[]);
 for(const label of ["Standard Security Scan","Post-Quantum Readiness Scan","Comprehensive Scan"]) assert.ok(html.includes(label));
});
test("quantum workspace links and loading state render before fetching",()=>{
 require.extensions[".css"]=()=>{};
 const Workspace=require("../src/quantum/Workspace").default;
 const html=renderToStaticMarkup(React.createElement(MemoryRouter,{initialEntries:["/quantum/overview"]},React.createElement(AppShell,null,React.createElement(Workspace))));
 for(const id of ["overview","inventory","risk","advisor","agility","reports"]) assert.ok(html.includes("/quantum/"+id));
 assert.match(html,/Loading scans/);
 assert.match(html,/cannot certify quantum safety/);
});

test("Advice groups preserve all source locations and order",()=>{
 const {groupAdvice}=require("../src/quantum/advice");
 const rows=["A","B","A"].map((advice,line)=>({advice,line}));
 assert.deepEqual(groupAdvice(rows),[["A",[rows[0],rows[2]]],["B",[rows[1]]]]);
});

test("Source masks flagged files, credential assignments and multiline keys",()=>{
 const {evidence,safeText}=require("../src/components/Evidence")
 assert.doesNotMatch(evidence({is_secret:true},"sensitive-example"),/sensitive-example/)
 assert.doesNotMatch(evidence({context_info:{snippet_redacted:true}},"withheld-data"),/withheld-data/)
 assert.doesNotMatch(evidence({},"-----BEGIN PRIVATE KEY-----\nshort\n-----END PRIVATE KEY-----"),/short/)
 assert.equal(safeText('x = 1\nAPI_KEY = "example-value"\ny = 2'),"x = 1\n[redacted]\ny = 2")
 assert.equal(safeText("https://demo:example@host.invalid/"),"[redacted]")
})
test("Source marks reported lines only and escapes repository HTML",()=>{
 const {Source}=require("../src/components/Evidence")
 const source=code_snippet=>renderToStaticMarkup(React.createElement(Source,{finding:{start_line:6,code_snippet}}))
 assert.match(source("5 | one\n6 | two\n7 | three"),/class="marked"><span>6/)
 assert.doesNotMatch(source("<script>alert(1)</script>"),/<script>|class="marked"/)
 assert.match(source(null),/No source snippet/)
})
test("Distribution preserves counts and handles empty results",()=>{
 const {Distribution}=require("../src/components/Metrics")
 const show=counts=>renderToStaticMarkup(React.createElement(Distribution,{counts}))
 assert.match(show({}),/No findings/)
 assert.match(show({critical:3,low:9}),/25.0% of findings/)
})

test("ZIP source uses a file picker, independent action and bounded instructions",()=>{
 const {ScannerPage}=require("../src/pages/ScannerPage");
 const html=renderToStaticMarkup(React.createElement(MemoryRouter,null,React.createElement(ScannerPage)));
 assert.match(html,/accept="\.zip,application\/zip"/);
 assert.match(html,/Drop a ZIP/);
 assert.match(html,/50 MiB/);
 assert.match(html,/Scan ZIP/);
});

test("ZIP abort reconciles the same upload token and only confirms a server cancellation",async()=>{
 const {ZipScan}=require("../src/components/ZipScan");
 const original={useState:React.useState,useRef:React.useRef,useEffect:React.useEffect};
 const transport=global.XMLHttpRequest, fetch=global.fetch;
 let xhr, message, verified=false;
 try {
  global.XMLHttpRequest=class {
   constructor(){xhr=this;this.upload={};this.headers={}}
   open(){}
   setRequestHeader(k,v){this.headers[k]=v}
   send(){}
  };
  global.fetch=async path=>{
   const key=xhr.headers["X-Upload-ID"];
   assert.match(key,/^[a-f0-9]{32}$/);
   assert.equal(path,"/api/scans/zip/"+key+"/cancel");
   verified=true;
   return {ok:true,json:async()=>({status:"cancelled"})};
  };
  React.useRef=current=>({current});
  React.useEffect=()=>{};
  const states=[{name:"qa.zip",size:120},undefined,"",false];
  React.useState=()=>[states.shift(),v=>{if(typeof v==="string")message=v}];
  const view=ZipScan({disabled:false,options:{},busy:()=>{},started:()=>assert.fail("unexpected start")});
  view.props.children.at(-1).props.onClick();
  await xhr.onabort();
  assert.ok(verified);
  assert.match(message,/accepted scan was cancelled/);
  global.fetch=async()=>({ok:false,status:409});
  await xhr.onabort();
  assert.match(message,/unconfirmed/);
 } finally {
  Object.assign(React,original);
  global.XMLHttpRequest=transport;
  global.fetch=fetch;
 }
});

test("source link distinguishes an unpublished build from an exact revision",()=>{
  const {SourceCode}=require("../src/components/Identity");
  const source=()=>renderToStaticMarkup(React.createElement(SourceCode));
  assert.match(source(),/Source Code \(upstream\)/);
  try {
    global.__SOURCE_REVISION__="a".repeat(40);
    const link=source();
    assert.ok(link.includes('href="https://github.com/divijkulkarni/RepoCooked/tree/'+global.__SOURCE_REVISION__+'"'));
    assert.match(link,/>Source Code</);
  } finally {
    delete global.__SOURCE_REVISION__;
  }
});
