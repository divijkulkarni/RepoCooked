"use strict";
// A standalone, dependency-free reader for CodeGuard v1 reports.
const $ = id => document.getElementById(id);
const decisions = ["Open", "In progress", "Resolved", "Dismissed"];
const levels = ["Critical", "High", "Medium", "Low"];
const limit = 128 * 1024 * 1024;
const pageSize = 12;
let current, baseline, rows = [], filtered = [], selected, page = 0, dirty = false, loadingBaseline = false;

function applicableCount(tools) {
  return tools.filter(tool=>!["skipped","not_applicable"].includes(tool.status)).length;
}
function element(tag, text, className) {
  const el = document.createElement(tag);
  if (text != null) el.textContent = text;
  if (className) el.className = className;
  return el;
}
function button(label, fn) {
  const el = element("button",label);
  el.onclick = fn;
  return el;
}
function text(value, n=800) {
  return typeof value === "string" ? value.slice(0,n) : "";
}
function parseReport(data) {
  const pack = data?.format === "codeguard-review-1";
  const report = pack ? data.report : data;
  const repo = report?.repository;
  const scan = report?.scan;
  const findings = report?.findings;
  if (!text(repo?.owner) || !text(repo.name) || !text(scan?.id) || scan.status !== "completed" ||
      !Array.isArray(findings) || findings.length > 20000 || findings.length !== scan.total_findings ||
      !Array.isArray(scan.analyzer_statuses) || scan.analyzer_statuses.length > 100 ||
      scan.analyzer_statuses.some(a=>!text(a?.status) || !text(a?.name))) {
    throw Error("Choose a completed RepoCooked or legacy CodeGuard JSON report with matching finding counts and analyzer statuses (up to 20,000 findings).");
  }
  const seen = new Map();
  const items = findings.map((f,i)=>{
    const severity = levels.find(l=>l.toLowerCase()===text(f?.severity).toLowerCase());
    if (!severity || !text(f?.title) || !text(f.file_path) || !text(f.rule_id) || !text(f.analyzer))
      throw Error("Missing or invalid fields in finding "+(i+1)+".");
    const raw = JSON.stringify([f.analyzer,f.rule_id,f.file_path,f.start_line,f.title]);
    const occurrence = seen.get(raw) || 0;
    seen.set(raw,occurrence+1);
    const d = pack ? data.decisions?.[i] : null;
    return { f, key:raw+"#"+occurrence, severity, status:decisions.includes(d?.status)?d.status:"Open",
      owner:text(d?.owner,100), note:text(d?.note,3000), change:"" };
  });
  return { report, name:text(repo.owner)+"/"+text(repo.name), branch:text(repo.branch), scan,
    demo:report.example === true, items, tools:scan.analyzer_statuses };
}
function show(report) {
  current=report; baseline=null; dirty=false;
  $("intro").hidden=true; $("workspace").hidden=false;
  $("mode").textContent=report.demo?"Illustrative data":"Local session";
  $("label").textContent=report.demo?"EXAMPLE / FICTIONAL REPORT":"REVIEW / "+text(report.scan.id,16);
  $("name").textContent=report.name;
  $("meta").textContent=[report.branch||"Branch unknown",report.scan.completed_at||"Date unknown",
    Number.isInteger(report.scan.files_scanned)?report.scan.files_scanned+" files":""].filter(Boolean).join("   ·   ");
  const done=report.tools.filter(t=>t.status==="completed").length;
  $("coverage").replaceChildren();
  if (!done || done!==applicableCount(report.tools))
    $("coverage").append(element("div",done+" of "+applicableCount(report.tools)+" applicable tools completed. Review missing checks before drawing conclusions.","warn"));
  $("tools").replaceChildren();
  if (!report.tools.length) $("tools").append(element("p","No tool statuses were recorded."));
  for (const tool of report.tools) {
    const row=element("div",null,"row");
    row.append(element("b",text(tool.display_name)||text(tool.name)),
      element("span",text(tool.status).replace("_"," "),tool.status==="completed"?"tag done":"tag"),
      element("small",text(tool.message)));
    $("tools").append(row);
  }
  $("notice").textContent="";
  compare(null);
}
function compare(previous) {
  if(previous && (!current.branch || !previous.branch)) throw Error("Both reports must specify a branch.");
  if(previous && (current.name.toLowerCase()!==previous.name.toLowerCase() ||
      current.branch!==previous.branch || current.demo!==previous.demo))
    throw Error("Use a baseline from the same repository and branch.");
  if(previous && current.scan.id===previous.scan.id) throw Error("Choose a different run for comparison.");
  baseline=previous;
  const before=new Map((previous?.items||[]).map(item=>[item.key,item]));
  rows=current.items.slice();
  let added=0;
  for (const item of rows) {
    item.change=previous?(before.delete(item.key)?"Repeated":"Added"):"";
    if (item.change==="Added") added++;
  }
  for (const item of before.values()) rows.push({...item,change:"Absent"});
  $("delta").hidden=$("change").hidden=!previous;
  if(previous){
    const signature=r=>JSON.stringify(r.tools.filter(t=>t.status==="completed").map(t=>t.name).sort());
    const warning=signature(previous)!==signature(current)?" Completed tools differ.":"";
    $("delta").textContent="Baseline "+text(previous.scan.id,18)+" · "+added+" added · "+
      (current.items.length-added)+" repeated · "+before.size+" absent."+warning+
      " A moved line can change a match. Absence does not confirm a fix. ";
    $("delta").append(button("Remove baseline",()=>compare(null)));
  }
  for (const id of ["change","state","severity","search"]) $(id).value="";
  stats(); apply();
}
function stats(){
  const items=current.items, done=current.tools.filter(t=>t.status==="completed").length;
  const closed=items.filter(i=>["Resolved","Dismissed"].includes(i.status)).length;
  $("stats").replaceChildren();
  for (const [label,value,hint] of [
    ["Current findings",items.length,"After deduplication"],
    ["Critical + high",items.filter(i=>levels.indexOf(i.severity)<2).length,"Reported severity"],
    ["Tools completed",done+" / "+applicableCount(current.tools),"Applicable checks"],
    ["Review complete",closed+" / "+items.length,"Resolved or dismissed"]]){
    const card=element("div",null,"stat");
    card.append(element("small",label),element("strong",value),element("small",hint));
    $("stats").append(card);
  }
}
function apply(keep=false){
  const q=$("search").value.trim().toLowerCase();
  filtered=rows.filter(item=>
    (!$("change").value||$("change").value===item.change)&&
    (!$("severity").value||$("severity").value===item.severity)&&
    (!$("state").value||$("state").value===item.status)&&
    [item.f.title,item.f.file_path,item.f.rule_id,item.f.analyzer].some(v=>v.toLowerCase().includes(q)));
  if(!keep) page=0;
  page=Math.min(page,Math.max(0,Math.ceil(filtered.length/pageSize)-1));
  if(!keep || !filtered.includes(selected)) selected=filtered[page*pageSize];
  list(); detail();
}
function list(){
  $("list").replaceChildren(); $("pages").replaceChildren();
  $("count").textContent=filtered.length+" of "+rows.length;
  $("csv").disabled=!filtered.length;
  if(!filtered.length) $("list").append(element("div",rows.length?"No matches. Try another filter.":"No findings recorded. Check tool coverage.","cap"));
  for(const item of filtered.slice(page*pageSize,(page+1)*pageSize)){
    const b=button("",()=>{selected=item;list();detail();if(innerWidth<=900)$("detail").scrollIntoView();});
    b.className="item"; b.setAttribute("aria-pressed",String(item===selected));
    const line=element("div",null,"row");
    line.append(element("span",item.severity,"tag "+item.severity),element("small",item.change),
      element("small",item.status,"push"));
    b.append(line,element("b",text(item.f.title)),element("code",text(item.f.file_path)+":"+(item.f.start_line??"—")));
    $("list").append(b);
  }
  const pages=Math.ceil(filtered.length/pageSize);
  if(pages>1){
    const go=n=>{page=n;selected=filtered[n*pageSize];list();detail();$("list").scrollTop=0;};
    if(page) $("pages").append(button("Previous",()=>go(page-1)));
    $("pages").append(element("small",(page+1)+" / "+pages));
    if(page+1<pages) $("pages").append(button("Next",()=>go(page+1)));
  }
}
function detail(){
  const box=$("detail"); box.replaceChildren();
  if(!selected){box.append(element("p","Select a finding to see its details."));return;}
  const item=selected, f=item.f;
  box.append(element("code",text(f.analyzer)+" / "+text(f.rule_id)),element("h2",text(f.title)),
    element("code",text(f.file_path)+":"+(f.start_line??"—")));
  if(f.is_secret) box.append(element("p","Sensitive details withheld."));
  else{
    if(text(f.description))box.append(element("p",text(f.description,3000)));
    if(text(f.remediation))box.append(element("h3","Recommended action"),element("p",text(f.remediation,3000)));
    if(text(f.ai_assessment?.summary))box.append(element("h3",f.ai_assessment.is_ai_generated===true?"AI summary · verify before use":"Local explanation"),
      element("p",text(f.ai_assessment.summary,2000)));
  }
  if(item.change==="Absent"){box.append(element("p","Baseline only · read-only"));return;}
  box.append(element("hr"));
  for (const [key,label,type,max] of [["status","Decision","select"],["owner","Assigned to","input",100],["note","Review notes","textarea",3000]]) {
    const group=element("label",label), input=element(type);
    input.setAttribute("aria-label",label);
    if(key==="status")for(const v of decisions)input.add(new Option(v,v));
    else input.maxLength=max;
    input.value=item[key];
    input.oninput=()=>{item[key]=input.value;dirty=true;$("save").textContent="Save changes ↓";
      if(key==="status"){stats(); if($("state").value)apply(true);else list();}};
    group.append(input);box.append(group);
  }
}
function printSummary(){
  // Deliberately omit paths, excerpts, notes, assignees and generated text.
  const out=$("printout");
  out.replaceChildren(element("b","REPOCOOKED    /    REVIEW SUMMARY"),
    element("h1",current.name),element("p",[current.branch,current.scan.id,current.scan.completed_at].filter(Boolean).join(" · ")));
  if(current.demo)out.append(element("h2","Illustration only · fictional data"));
  const count=current.tools.filter(t=>t.status==="completed").length;
  out.append(element("h2",count+" of "+applicableCount(current.tools)+" applicable tools completed"));
  for(const t of current.tools)out.append(element("p",text(t.display_name||t.name)+" · "+text(t.status).replace("_"," ")));
  out.append(element("h2",current.items.length+" reported findings"));
  for(const level of levels){
    const group=current.items.filter(i=>i.severity===level);
    out.append(element("p",level+" · "+group.length+" total, "+group.filter(i=>i.status==="Open"||i.status==="In progress").length+" awaiting review or action"));
  }
  out.append(element("h2","Decisions"));
  for(const status of decisions)out.append(element("p",status+" · "+current.items.filter(i=>i.status===status).length));
  if(baseline){
    out.append(element("h2","Comparison with "+text(baseline.scan.id)));
    out.append(element("p",["Added","Repeated","Absent"].map(k=>k+" "+rows.filter(i=>i.change===k).length).join(" · ")));
    out.append(element("p","A moved line or a change in checks can explain a missing result."));
  }
  out.append(element("hr"),element("p","This summary includes the entire current report, independent of filters. Review decisions are recorded by the reviewer and have not been independently verified. Missing checks leave gaps."));
  window.print();
}
$("print").onclick=printSummary;
function download(name,body,type){
  const url=URL.createObjectURL(new Blob([body],{type}));
  const link=element("a");link.download=name;link.href=url;link.click();
  setTimeout(()=>URL.revokeObjectURL(url),30000);
}
function csvCell(v){
  let s=String(v??"");
  if(/^[\s\uFEFF]*[=+@-]|^[\t\r\n]/.test(s))s="'"+s;
  return '"'+s.replaceAll('"','""')+'"';
}
$("csv").onclick=()=>{
  const lines=[["Severity","Title","Rule","Path","Line","Analyzer","Change","Decision","Owner","Note"],
    ...filtered.map(i=>[i.severity,i.f.title,i.f.rule_id,i.f.file_path,i.f.start_line,i.f.analyzer,i.change,i.status,i.owner,i.note])];
  download("repocooked-list.csv","\uFEFF"+lines.map(r=>r.map(csvCell).join(",")).join("\r\n"),"text/csv;charset=utf-8");
};
$("save").onclick=()=>{
  const body=JSON.stringify({format:"codeguard-review-1",report:current.report,
    decisions:current.items.map(({status,owner,note})=>({status,owner,note}))},null,0);
  if(new Blob([body]).size>limit){
    $("notice").textContent="Review exceeds 128 MB. Export the filtered list as CSV instead.";return;
  }
  download("repocooked-review.json",body,"application/json");
  dirty=false;$("save").textContent="Save review ↓";
  $("notice").textContent="Review download requested. Keep the JSON to resume later. Baselines are loaded separately.";
};
function pick(base){loadingBaseline=base;$("upload").value="";$("upload").click();}
$("compare").onclick=()=>pick(true);
$("upload").onchange=async e=>{
  try{
    const file=e.target.files[0];if(!file)return;
    if(file.size>limit)throw Error("File exceeds 128 MB.");
    const result=parseReport(JSON.parse(await file.text()));
    $("notice").textContent="";
    if(loadingBaseline)compare(result);else show(result);
  }catch(err){$("notice").textContent=err instanceof SyntaxError?"Invalid JSON file.":err.message;}
};
document.querySelector('[data-action=open]').onclick=()=>pick(false);
$("close").onclick=()=>{
  if(dirty&&!confirm("Discard unsaved changes?"))return;
  location.replace(location.href.split("?")[0]);
};
window.addEventListener("beforeunload",e=>{if(dirty){e.preventDefault();e.returnValue=true;}});
for(const value of decisions)$("state").add(new Option(value,value));
for(const id of ["search","state","severity","change"])$(id).oninput=()=>apply();
document.querySelector('[data-action=demo]').onclick=()=>{
  const titles=["Document a release decision","Review a configuration change","Check a dependency update","Remove an unused import","Update the onboarding guide"];
  show(parseReport({example:true,repository:{owner:"example",name:"orbit",branch:"release"},
    scan:{id:"example-only",status:"completed",total_findings:5,files_scanned:27,
      analyzer_statuses:[{name:"Example checks",status:"completed"},{name:"Example review",status:"skipped"}]},
    findings:titles.map((title,i)=>({title,severity:levels[Math.min(i+1,3)],rule_id:"EX-"+(i+1),analyzer:"Example checks",
      file_path:["release.md","config.json","package.json","src/index.ts","README.md"][i],start_line:i+2,
      description:"Illustrative review item. Use the decision, assignee and notes fields to plan follow-up work."}))}));
};
if(location.protocol!=="file:"){
  $("back").hidden=false;
  const id=new URLSearchParams(location.search).get("scan");
  if(id&&/^[a-zA-Z0-9_-]{1,90}$/.test(id)){
    $("intro").hidden=true;$("notice").textContent="Loading report…";
    fetch("/api/reports/"+id+"?format=json",{signal:AbortSignal.timeout(15000),redirect:"error"})
      .then(r=>{if(!r.ok)throw Error();return r.json();})
      .then(data=>{
        const parsed=parseReport(data);
        if(parsed.scan.id!==id)throw Error();
        show(parsed);
        $("previous").hidden=false;
        $("previous").onclick=async()=>{
          $("previous").disabled=true;
          $("compare").disabled=true;
          try{
            const reply=await fetch("/api/reports/"+id+"/baseline",{signal:AbortSignal.timeout(15000),redirect:"error"});
            if(!reply.ok)throw Error(reply.status===404?"No earlier completed report for this branch.":"Could not load the previous report.");
            compare(parseReport(await reply.json()));
            $("notice").textContent="";
          }catch(err){$("notice").textContent=err.message;}
          finally{$("previous").disabled=false;$("compare").disabled=false;}
        };
      }).catch(()=>{
        $("intro").hidden=false;
        $("notice").textContent="Could not read the API report. Download JSON in Reports and open the file here.";
      });
  }
}
