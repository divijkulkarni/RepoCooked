import React from "react";
import {Link} from "react-router-dom";
import {ArrowRight, ArrowUpRight, FlaskConical, ScanLine, Network, FileCheck2} from "lucide-react";
import {Brand,Furnace} from "../components/Identity";

export function LandingPage(){
 return <div className="home">
  <header><div className="frame"><Brand/><nav><a href="#workflow">How it works</a><Link to="/reports">Reports</Link></nav><Link className="btn-secondary" to="/dashboard">Dashboard <ArrowUpRight size={16}/></Link></div></header>
  <main className="frame">
    <section className="hero">
      <div><div className="eyebrow"><i/> Repository security auditor</div>
        <h1>How <em>cooked</em> is<br/>your repository?</h1>
        <p>Find risky code, exposed secrets and vulnerable dependencies. Review the evidence behind each finding and decide what to fix first.</p>
        <div className="actions"><Link to="/scanner" className="btn-primary">Scan a repository <ArrowRight size={18}/></Link><Link className="btn-secondary" to="/scanner#samples"><FlaskConical size={17}/> Try a sample</Link></div>
        <small>Public GitHub repositories and bundled examples</small>
      </div>
      <Furnace/>
    </section>
    <div className="toolbelt"><span>Integrations</span>{["Semgrep","Bandit","Ruff","Gitleaks","pip-audit","npm audit"].map(t=><b key={t}>{t}</b>)}</div>
    <section id="workflow"><div className="eyebrow">How it works</div>
       <h2>From a GitHub link to a fix list.</h2>
       <div className="steps">
         <Link to="/scanner"><ScanLine/>01 / Scan<h3>Choose your checks</h3><p>Select the tools for your project. See which checks ran and where coverage was partial.</p></Link>
         <Link to="/intelligence"><Network/>02 / Inspect<h3>Understand the source</h3><p>Separate application files from libraries and explore related findings together.</p></Link>
         <Link to="/reports"><FileCheck2/>03 / Review<h3>Share the evidence</h3><p>Compare reports, record decisions and export a summary for your team.</p></Link>
       </div>
    </section>
  </main>
  <footer className="frame"><Brand/><a href="/review/index.html">Review workspace ↗</a></footer>
 </div>
}
