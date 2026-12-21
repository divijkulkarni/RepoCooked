const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");
const base = path.resolve(__dirname,"../public/review");
const source = fs.readFileSync(path.join(base,"review.js"),"utf8");
const html = fs.readFileSync(path.join(base,"index.html"),"utf8");
class Control {
  constructor(){ this.children=[]; this.value=""; this.textContent=""; }
  add(v){this.children.push(v)}
  append(...v){ this.children.push(...v); }
  replaceChildren(...v){this.children=v;this.textContent=""}
  setAttribute(k,v){this[k]=v}
  click(){this.onclick?.()}
}
function setup() {
  const controls = Object.fromEntries([...html.matchAll(/id="(.*?)"/g)].map(m=>[m[1],new Control()]));
  const sandbox = vm.createContext({
    location:{protocol:"file:"}, window:{addEventListener(){}}, innerWidth:1200, Blob, Option:Control,
    document:{getElementById:id=>controls[id], createElement:()=>new Control(),
      querySelector:s=>controls[s] ||= new Control()}
  });
  vm.runInContext(source+'\n download=(name,body)=>{globalThis.result={name,body}};', sandbox);
  return {controls,run:code=>vm.runInContext(code,sandbox),sandbox};
}
const finding = {title:"Example",analyzer:"lint",severity:"low",rule_id:"sample",file_path:"doc",start_line:1};
function report(id="new",items=[finding]){
 return {repository:{owner:"team",name:"docs",branch:"release"},scan:{id,status:"completed",
   total_findings:items.length,analyzer_statuses:[{name:"lint",status:"completed"}]},findings:items};
}
function start(data=report()){
 const env=setup(); env.sandbox.data=data;env.run("show(parseReport(data))");return env;
}
test("reject incomplete or inconsistent reports",()=>{
 for (const input of [null,{}, {...report(),findings:[]},report("new",[{}]),report("new",[null])])
   assert.throws(()=>start(input));
});
test("save and reopen decisions, note and owner",()=>{
 const {run,controls,sandbox}=start();
 run('selected.status="Resolved";selected.note="reviewed";selected.owner="Dev"');
 controls.save.click();
 const reopened=start(JSON.parse(sandbox.result.body));
 assert.equal(reopened.run('selected.note'),"reviewed");
 assert.equal(reopened.run('selected.status'),"Resolved");
 assert.equal(reopened.run('selected.owner'),"Dev");
});
test("comparison handles duplicates and keeps absent rows read-only",()=>{
 const {run,controls,sandbox}=start(report("new",[finding,finding]));
 sandbox.previous=report("old",[finding,{...finding,start_line:3}]);
 run("compare(parseReport(previous))");
 assert.equal(run("rows.map(r=>r.change).join()"),"Repeated,Added,Absent");
 controls.change.value="Absent";controls.change.oninput();
 assert.match(controls.detail.children.at(-1).textContent,/read-only/);
});
test("reject mismatched or identical baseline",()=>{
 const {run,sandbox}=start();
 assert.throws(()=>run("compare(parseReport(data))"),/different run/);
 sandbox.previous=report("old");sandbox.previous.repository.name="other";
 assert.throws(()=>run("compare(parseReport(previous))"),/same repository/);
});
test("filters work together, CSV quotes data and guards formula prefixes",()=>{
 const {controls,sandbox}=start(report("new",[finding,{...finding,title:'=Test,"value"',severity:"high"}]));
 controls.search.value="test";controls.severity.value="High";controls.search.oninput();
 assert.equal(controls.count.textContent,"1 of 2");
 controls.csv.click();
 assert.ok(sandbox.result.body.includes("'=Test,"+'""value""'));
 assert.ok(!sandbox.result.body.includes("Example"));
});
test("empty results and coverage warnings are independent",()=>{
 const r=report("a",[]);r.scan.analyzer_statuses=[];
 const {controls}=start(r);
 assert.equal(controls.csv.disabled,true);assert.match(controls.coverage.children[0].textContent,/0 of 0/);
});
test("pagination and literal rendering of source text",()=>{
 const r=report("a",Array.from({length:13},(_,i)=>({...finding,title:"<b>"+i+"</b>"})));
 const {controls}=start(r);
 assert.equal(controls.list.children.length,12);
 controls.pages.children.at(-1).click();
 assert.equal(controls.detail.children[1].textContent,"<b>12</b>");
 assert.doesNotMatch(source,/innerHTML|insertAdjacentHTML/);
});
test("example is explicit, separate and reopens as an example",()=>{
 const {controls,sandbox}=setup();
 controls["[data-action=demo]"].click();controls.save.click();
 assert.equal(start(JSON.parse(sandbox.result.body)).controls.mode.textContent,"Illustrative data");
});
test("print summary excludes private notes and file paths",()=>{
 const {controls,run}=start();
 run('window.print=()=>{};selected.note="private-note";selected.owner="private-owner";selected.f.file_path="private-path"');
 controls.print.click();
 const output=controls.printout.children.map(c=>c.textContent).join(" ");
 assert.match(output,/reported findings/);
 assert.doesNotMatch(output,/private-/);
});
test("excluded and inapplicable tools do not generate false coverage gaps",()=>{
 const r=report("a",[]);
 r.scan.analyzer_statuses.push({name:"x",status:"not_applicable"},{name:"y",status:"skipped"});
 assert.equal(start(r).controls.coverage.children.length,0);
 r.scan.analyzer_statuses.push({name:"z",status:"unavailable"});
 assert.match(start(r).controls.coverage.children[0].textContent,/1 of 2 applicable/);
});
