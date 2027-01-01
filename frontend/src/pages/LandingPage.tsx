import React from "react";
import { Link } from "react-router-dom";
import {
  ArrowRight,
  ArrowUpRight,
  FlaskConical,
  ScanLine,
  Network,
  FileCheck2,
} from "lucide-react";
import { Brand, SourceCode } from "../components/Identity";

export function LandingPage() {
  const [crypto, setCrypto] = React.useState(false);
  const repo = "https://github.com/divijkulkarni/RepoCooked";
  return (
    <div className="home" id="repocooked">
      <header>
        <div className="frame">
          <Brand />
          <nav>
            <a href="#workflow">How it works</a>
            <Link to="/reports">Reports</Link>
          </nav>
          <Link className="btn-secondary" to="/dashboard">
            Dashboard <ArrowUpRight size={16} />
          </Link>
        </div>
      </header>
      <main className="frame">
        <section className="hero">
          <div>
            <div className="eyebrow">
              <i /> Repository security auditor
            </div>
            <h1>
              Understand your code.
              <br />
              <em>Prepare for what’s next.</em>
            </h1>
            <p>
              Find risky code, exposed secrets and vulnerable dependencies.
              Review the evidence behind each finding and decide what to fix
              first.
            </p>
            <div className="actions">
              <Link to="/scanner" className="btn-primary">
                Start scanning <ArrowRight size={18} />
              </Link>
              <Link className="btn-secondary" to="/scanner#samples">
                <FlaskConical size={17} /> Try a sample
              </Link>
            </div>
            <small>
              Local-first analysis. GitHub access and online checks require a
              connection.
            </small>
          </div>
          <div className="demo panel">
            <div className="page-line">
              <code>example / atlas</code>
              <small>Illustrative preview</small>
            </div>
            <div className="row">
              {["Security", "Quantum readiness"].map((name, i) => (
                <button
                  key={name}
                  aria-pressed={crypto === !!i}
                  onClick={() => setCrypto(!!i)}
                >
                  {name}
                </button>
              ))}
            </div>
            <article aria-live="polite">
              <code>
                {crypto ? "transport / policy.yml" : "web / preferences.ts"}
              </code>
              <h2>
                {crypto ? "Public-key signature" : "Unvalidated preference"}
              </h2>
              <pre>
                {crypto ? "signature: RSA-2048" : "saveTheme(input.theme)"}
              </pre>
              <p>
                {crypto
                  ? "Confirm where signatures are verified and which clients must migrate together."
                  : "Check the requested theme against the supported values before saving."}
              </p>
            </article>
          </div>
        </section>
        <div className="toolbelt">
          <span>Integrations</span>
          {[
            "Semgrep",
            "Bandit",
            "Ruff",
            "Gitleaks",
            "pip-audit",
            "npm audit",
            "Build policy",
          ].map((t) => (
            <b key={t}>{t}</b>
          ))}
        </div>
        <section id="workflow">
          <div className="eyebrow">How it works</div>
          <h2>From a GitHub link to a fix list.</h2>
          <div className="steps">
            <Link to="/scanner">
              <ScanLine />
              01 / Scan<h3>Choose your checks</h3>
              <p>
                Select the tools for your project. See which checks ran and
                where coverage was partial.
              </p>
            </Link>
            <Link to="/intelligence">
              <Network />
              02 / Inspect<h3>Understand the source</h3>
              <p>
                Trace related findings or run a separate cryptographic inventory
                to plan migration.
              </p>
            </Link>
            <Link to="/reports">
              <FileCheck2 />
              03 / Review<h3>Share the evidence</h3>
              <p>
                Compare reports, record decisions and export a summary for your
                team.
              </p>
            </Link>
          </div>
        </section>
      </main>
      <footer className="frame">
        <Brand />
        <a href={repo + "#readme"}>Documentation</a>
        <SourceCode />
        <a href="/review/index.html">Review workspace ↗</a>
      </footer>
    </div>
  );
}
