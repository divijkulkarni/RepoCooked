import React, { useEffect, useState } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import {
  ScanSearch,
  Github,
  FlaskConical,
  CheckCircle2,
  AlertCircle,
  Loader2,
  ArrowRight,
  Shield,
} from "lucide-react";
import { api } from "../lib/api";
import type { SampleRepo, ScanDetail } from "../types/api";
import { StatusBadge } from "../components/Badges";

const GITHUB_URL_RE = /^https:\/\/github\.com\/[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?\/[A-Za-z0-9._-]+(?:\.git)?(?:\/tree\/[A-Za-z0-9._/-]+)?\/?$/;

const ANALYZER_OPTIONS = [
  { name: "semgrep", label: "Semgrep (Multi-language)" },
  { name: "bandit", label: "Bandit (Python)" },
  { name: "ruff", label: "Ruff (Python quality & S-rules)" },
  { name: "gitleaks", label: "Gitleaks (Secrets)" },
  { name: "pip-audit", label: "pip-audit (Python deps)" },
  { name: "npm-audit", label: "npm audit (Node lockfiles)" },
];

export function ScannerPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const [url, setUrl] = useState("");
  const [branch, setBranch] = useState("");
  const [enableAi, setEnableAi] = useState(false);
  const [selectedAnalyzers, setSelectedAnalyzers] = useState<string[]>(
    ANALYZER_OPTIONS.map((a) => a.name)
  );
  const [samplesError,setSamplesError] = useState(false);
  const [samples, setSamples] = useState<SampleRepo[]>([]);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [activeScan, setActiveScan] = useState<ScanDetail | null>(null);
  const [pending, setPending] = useState("");

  useEffect(() => {
    api.getSamples().then(setSamples).catch(() => setSamplesError(true));

  }, []);

  useEffect(() => {
    if(location.hash === "#samples" && samples.length) document.getElementById("samples")?.scrollIntoView();
  },[location.hash,samples.length]);

  useEffect(() => {
    if (activeScan?.id) document.getElementById("live-scan")?.scrollIntoView({block:"start"});
  },[activeScan?.id]);

  const urlTrimmed = url.trim();
  const urlValid = !urlTrimmed || GITHUB_URL_RE.test(urlTrimmed);

  const toggleAnalyzer = (name: string) => {
    setSelectedAnalyzers((prev) =>
      prev.includes(name) ? prev.filter((item) => item !== name) : [...prev, name]
    );
  };

  const startPolling = (scanId: string) => setPending(scanId);

  useEffect(() => {
    if (!pending) return;
    let live = true;
    let failures = 0;
    let timer: number;
    async function refresh() {
      try {
        const result = await api.getScan(pending);
        if (!live) return;
        failures = 0;
        setActiveScan(result);
        setError(null);
        if (["completed", "failed"].includes(result.status)) {
          setPending("");
          return;
        }
      } catch {
        if (!live) return;
        if (++failures >= 4) {
          setPending("");
          setError("Connection interrupted. Check Recent scans before resubmitting.");
          return;
        }
        setError("Reconnecting to the backend…");
      }
      timer = window.setTimeout(refresh, 1500 * (1 + failures));
    }
    void refresh();
    return () => { live = false; window.clearTimeout(timer); };
  }, [pending]);

  const handleScanGithub = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting || pending || !selectedAnalyzers.length) return;
    if (!urlTrimmed || !urlValid) {
      setError("Enter a valid public HTTPS GitHub URL (e.g. https://github.com/owner/repo).");
      return;
    }
    setSubmitting(true);
    setError(null);
    setActiveScan(null);
    try {
      const scan = await api.createScan({
        url: urlTrimmed,
        branch: branch.trim() || undefined,
        enable_ai: enableAi,
        selected_analyzers: selectedAnalyzers,
      });
      startPolling(scan.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to start scan.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleScanSample = async (sampleName: string) => {
    setSubmitting(true);
    setError(null);
    setActiveScan(null);
    try {
      const scan = await api.createScan({
        sample_name: sampleName,
        enable_ai: enableAi,
        selected_analyzers: selectedAnalyzers,
      });
      startPolling(scan.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to launch sample scan.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-6 scan-layout">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-100">Repository scanner</h1>
        <p className="text-sm text-slate-400 mt-1">
          Use your own repository, an authorized project or a bundled example.
        </p>
      </div>

      {/* GitHub URL Form */}
      <form onSubmit={handleScanGithub} className="panel scanform p-6 space-y-5">
        <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
          <Github className="h-4.5 w-4.5 text-blue-400" />
          Public GitHub repository
        </div>

        <div className="grid md:grid-cols-12 gap-4">
          <div className="md:col-span-9">
            <label htmlFor="repo-url" className="block text-xs text-slate-400 mb-1.5">Repository URL (HTTPS only)</label>
            <input
              id="repo-url" type="url"
              className={`input-dark font-mono text-xs ${
                !urlValid ? "border-red-500/70 focus:border-red-500 focus:ring-red-500" : ""
              }`}
              placeholder="https://github.com/owner/repository"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
            />
            {!urlValid && (
              <p className="text-[11px] text-red-400 mt-1">
                Only public https://github.com/&lt;owner&gt;/&lt;repo&gt; URLs are permitted (SSRF protection).
              </p>
            )}
          </div>
          <div className="md:col-span-3">
            <label className="block text-xs text-slate-400 mb-1.5" htmlFor="branch">Branch (optional)</label>
            <input
              id="branch" type="text"
              className="input-dark font-mono text-xs"
              placeholder="default branch"
              value={branch}
              onChange={(e) => setBranch(e.target.value)}
            />
          </div>
        </div>

        <div className="space-y-2.5">
          <div className="flex items-center justify-between text-sm"><strong>Analyzers · {selectedAnalyzers.length} of {ANALYZER_OPTIONS.length}</strong>
          <button type="button" className="hot text-xs" onClick={()=>setSelectedAnalyzers(selectedAnalyzers.length===ANALYZER_OPTIONS.length ? [] : ANALYZER_OPTIONS.map(o=>o.name))}>{selectedAnalyzers.length===ANALYZER_OPTIONS.length?"Clear selection":"Select all"}</button></div>
          <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-2">
            {ANALYZER_OPTIONS.map((opt) => (
              <label
                key={opt.name} data-tool={opt.name}
                className="flex items-center gap-2 rounded-lg border border-slate-800 bg-navy-900/70 px-3 py-2 text-xs text-slate-300 cursor-pointer hover:border-slate-700"
              >
                <input
                  type="checkbox"
                  checked={selectedAnalyzers.includes(opt.name)}
                  onChange={() => toggleAnalyzer(opt.name)}
                  className="rounded border-slate-600 bg-navy-950 text-blue-600"
                />
                <span><strong>{opt.label.split(" (")[0]}</strong><small>{opt.label.split(" (")[1].slice(0,-1)}</small></span>
              </label>
            ))}
          </div>
        </div>

        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pt-2 border-t border-slate-800">
          <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={enableAi}
              onChange={(e) => setEnableAi(e.target.checked)}
              className="rounded border-slate-600 bg-navy-950 text-indigo-500"
            />
            Generate explanations. External AI receives rule metadata only and selects review checks.
          </label>

          <button
            type="submit"
            disabled={submitting || !!pending || !urlTrimmed || !urlValid || selectedAnalyzers.length === 0}
            className="btn-primary shrink-0"
          >
            {submitting ? <Loader2 className="h-4 w-4 animate-spin" /> : <ScanSearch className="h-4 w-4" />}
            {pending ? "Scanning…" : "Start scan"}
          </button>
        </div>
      </form>

      {samplesError && <p className="text-amber-300" role="alert">Could not load sample repositories. Check the backend connection.</p>}
      {error && (
        <div role="alert" className="panel p-4 border-red-500/40 bg-red-500/10 text-xs text-red-300 flex items-center gap-2">
          <AlertCircle className="h-4 w-4 shrink-0" />
          {error}
        </div>
      )}

      {/* Built-in Samples */}
      {samples.length > 0 && (
        <div id="samples" className="panel p-6 space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <FlaskConical className="h-4.5 w-4.5 text-indigo-400" />
            Sample repositories
          </div>
          <p className="text-xs text-slate-400">
            Use the selected checks on deliberately flawed examples. No GitHub download required.
          </p>
          <div className="grid md:grid-cols-2 gap-4">
            {samples.map((s) => (
              <div
                key={s.name}
                className="rounded-lg border border-slate-800 bg-navy-900/70 p-4 flex flex-col justify-between gap-3"
              >
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-sm font-semibold text-slate-100 font-mono">{s.name}</span>
                    <span className="text-[11px] text-slate-400">{s.file_count} files</span>
                  </div>
                  <p className="text-xs text-slate-400 mt-1.5 leading-relaxed">{s.description}</p>
                  <div className="flex gap-1.5 mt-2">
                    {s.languages.map((l) => (
                      <span
                        key={l}
                        className="text-[10px] px-2 py-0.5 rounded bg-blue-500/10 text-blue-300 border border-blue-500/20"
                      >
                        {l}
                      </span>
                    ))}
                  </div>
                </div>
                <button
                  onClick={() => handleScanSample(s.name)}
                  disabled={submitting || !!pending || selectedAnalyzers.length === 0}
                  className="btn-secondary text-xs w-full"
                >
                  Scan {s.name}
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Live Scan Progress */}
      {activeScan && (
        <div id="live-scan" aria-live="polite" className="panel scanform p-6 space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              {activeScan.status === "completed" ? (
                <CheckCircle2 className="h-5 w-5 text-emerald-400" />
              ) : activeScan.status === "failed" ? (
                <AlertCircle className="h-5 w-5 text-red-400" />
              ) : (
                <Loader2 className="h-5 w-5 text-blue-400 animate-spin" />
              )}
              <div>
                <div className="text-sm font-semibold text-slate-100">
                  {activeScan.repository_owner}/{activeScan.repository_name}
                </div>
                <div className="text-xs text-slate-400">{activeScan.progress_stage}</div>
              </div>
            </div>
            <div className="flex items-center gap-2.5">
              <StatusBadge status={activeScan.status} />
              {["completed","failed"].includes(activeScan.status) && (
                <button
                  onClick={() => navigate(`/scans/${activeScan.id}`)}
                  className="btn-primary text-xs py-1.5"
                >
                  View Scan Results
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
          </div>

          <div className="h-2 w-full rounded-full bg-slate-800 overflow-hidden">
            <div
              className={`h-full transition-all duration-300 ${
                activeScan.status === "failed"
                  ? "bg-red-500"
                  : activeScan.status === "completed"
                  ? "bg-emerald-500"
                  : "bg-blue-500"
              }`}
              style={{ width: `${activeScan.progress_percent}%` }}
            />
          </div>

          {activeScan.branch && <p className="text-sm text-slate-300">Branch · {activeScan.branch}</p>}
          {activeScan.error_message && (
            <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-300">
              {activeScan.error_message}
            </div>
          )}

          {/* Detected Languages */}
          {activeScan.detected_languages?.distribution && activeScan.detected_languages.distribution.length > 0 && (
            <div className="space-y-2">
              <div className="text-xs font-medium text-slate-300">Detected Languages</div>
              <div className="flex flex-wrap gap-2">
                {activeScan.detected_languages.distribution.map((lang) => (
                  <span
                    key={lang.language}
                    className="rounded-md border border-slate-700 bg-navy-900 px-2.5 py-1 text-xs text-slate-200"
                  >
                    {lang.language} <span className="text-slate-400">({lang.files} files · {lang.percentage}% of code bytes)</span>
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* Analyzer Execution Status */}
          {activeScan.analyzer_statuses && activeScan.analyzer_statuses.length > 0 && (
            <div className="space-y-2">
              <div className="text-xs font-medium text-slate-300">Analyzer Execution Status</div>
              <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
                {activeScan.analyzer_statuses.map((st) => (
                  <div key={st.name} className="rounded-lg border border-slate-800 bg-navy-900/70 p-3 space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-slate-200">{st.display_name}</span>
                      <StatusBadge status={st.status} />
                    </div>
                    <div className="text-[11px] text-slate-400">
                      {st.findings_count} findings · {st.duration_seconds.toFixed(2)}s
                    </div>
                    <div className="text-[11px] text-slate-500 leading-snug">{st.message}</div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      <div className="flex items-start gap-2.5 text-xs text-slate-500 px-1">
        <Shield className="h-4 w-4 shrink-0 text-slate-400 mt-0.5" />
        <p>
          RepoCooked restricts downloads to approved GitHub HTTPS hosts, blocks private/loopback IPs,
          enforces archive/file size caps, rejects symlinks and path traversal, never executes scanned code or installs packages,
          and deletes temporary archives immediately after scanning.
        </p>
      </div>
    </div>
  );
}
