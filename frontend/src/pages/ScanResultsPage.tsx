import React, { useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  Search,
  FileBarChart2,
  Network,
  ArrowRight,
  Sparkles,
  Lock,
  Layers,
  AlertCircle,
} from "lucide-react";
import { api } from "../lib/api";
import type { Finding, FindingListResponse, ScanDetail } from "../types/api";
import { SeverityBadge, StatusBadge } from "../components/Badges";

const SEV_ORDER = ["critical", "high", "medium", "low"] as const;

export function ScanResultsPage() {
  const { scanId } = useParams<{ scanId: string }>();
  const [scan, setScan] = useState<ScanDetail | null>(null);
  const [findingsResp, setFindingsResp] = useState<FindingListResponse | null>(null);
  const [severity, setSeverity] = useState("all");
  const [analyzer, setAnalyzer] = useState("all");
  const [search, setSearch] = useState("");
  const [clusterId, setClusterId] = useState<number | undefined>(undefined);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [revision, retry] = useState(0);
  const [filtering, setFiltering] = useState(false);
  useEffect(() => {
    if (!scanId) return;
    let live = true;
    let timer: number;
    setError(null);
    setFiltering(true);
    async function load(id: string) {
      try {
        const detail = await api.getScan(id);
        if (!live) return;
        setScan(detail);
        const rows = await api.getFindings(id, { severity, analyzer, search, cluster_id: clusterId });
        if (!live) return;
        setFindingsResp(rows);
        if (["queued", "running"].includes(detail.status)) {
          timer = window.setTimeout(() => load(id), 2500);
        }
      } catch (err) {
        if (live) setError(err instanceof Error ? err.message : "Could not load scan.");
      } finally {
        if (live) { setLoading(false); setFiltering(false); }
      }
    }
    timer = window.setTimeout(() => load(scanId), 180);
    return () => { live = false; window.clearTimeout(timer); };
  }, [scanId, severity, analyzer, search, clusterId, revision]);

  const grouped = useMemo(() => {
    const map: Record<string, Finding[]> = { critical: [], high: [], medium: [], low: [] };
    for (const f of findingsResp?.findings || []) {
      const k = map[f.severity] ? f.severity : "low";
      map[k].push(f);
    }
    return map;
  }, [findingsResp]);

  if (loading) return <div className="panel p-8 text-sm text-slate-400">Loading scan results...</div>;
  if (error || !scan || !findingsResp) {
    return (
      <div className="panel p-6 border-red-500/40 bg-red-500/10 text-sm text-red-300 flex items-center gap-2">
        <AlertCircle className="h-4 w-4" />
        {error || "Scan not found."}
        <button className="btn-secondary" onClick={() => { setLoading(true); retry(v => v + 1); }}>Retry</button>
      </div>
    );
  }

  const applicable = scan.analyzer_statuses.filter(a => !["skipped", "not_applicable"].includes(a.status)).length;
  const completed = scan.analyzer_statuses.filter(a => a.status === "completed").length;
  const analyzers = Array.from(new Set([...Object.keys(findingsResp.analyzer_counts || {}),
    ...scan.analyzer_statuses.filter(t=>t.findings_count>0).map(t=>t.name), ...(analyzer==="all"?[]:[analyzer])]));
  const hasFilters = !!search || analyzer !== "all" || severity !== "all" || clusterId !== undefined;
  const reset = () => {setSearch(""); setAnalyzer("all"); setSeverity("all"); setClusterId(undefined);};

  return (
    <div className="space-y-6 results">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5 flex-wrap">
            <h1 className="text-2xl font-semibold text-slate-100">
              {scan.repository_owner}/{scan.repository_name}
            </h1>
            <StatusBadge status={scan.status} />
          </div>
          <p className="text-xs text-slate-400 mt-1 font-mono">
            Scan {scan.id.slice(0, 8)} · Branch: {scan.branch || "pending"} · {scan.files_scanned} files scanned ·{" "}
            {scan.duration_seconds?.toFixed(2) ?? "—"}s
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Link to={`/scans/${scan.id}/intelligence`} className="btn-secondary text-xs py-2">
            <Network className="h-3.5 w-3.5" />
            Repo Intelligence
          </Link>
          <a href={api.reportUrl(scan.id, "html", true)} className="btn-secondary text-xs py-2">
            <FileBarChart2 className="h-3.5 w-3.5" />
            HTML Report
          </a>
          <a href={api.reportUrl(scan.id, "json", true)} className="btn-primary text-xs py-2">
            <FileBarChart2 className="h-3.5 w-3.5" />
            JSON Report
          </a>
        </div>
      </div>

      {filtering && <p role="status">Updating results…</p>}
      {scan.status === "failed" && <div role="alert" className="text-red-300">{scan.error_message || "Scan failed"}</div>}
      <section className="panel p-4 text-sm text-slate-300 flex flex-wrap justify-between gap-3">
        <div>{completed} of {applicable} applicable tools completed · {scan.analyzer_statuses.length - applicable} excluded or inapplicable
          {completed < applicable && <p className="text-amber-300">Incomplete coverage. Review partial results and missing checks below.</p>}
        </div>
        {scan.status === "completed" && <a className="btn-secondary text-xs" href={`/review/index.html?scan=${encodeURIComponent(scan.id)}`}>Review &amp; compare</a>}
      </section>
      {/* Summary Strip */}
      <div className="grid sm:grid-cols-2 lg:grid-cols-5 gap-4">
        <div className="panel p-4 lg:col-span-2 flex items-center justify-between gap-4">
          <div>
            <div className="text-[11px] uppercase tracking-wider text-slate-400">
              Heuristic risk
            </div>
            <div className="flex items-center gap-2.5 mt-1">
              <span className="text-3xl font-bold font-mono text-slate-100">
                {completed ? scan.overall_risk_score.toFixed(2) : "—"}
              </span>
              {completed > 0 && <SeverityBadge severity={scan.overall_severity} />}
            </div>
            <div className="text-[11px] text-slate-500 mt-1">
              0.4S + 0.3C + 0.2E + 0.1X
            </div>
          </div>
        </div>

        <div className="panel p-4">
          <div className="text-[11px] text-slate-400 uppercase tracking-wider">Unique Findings</div>
          <div className="text-2xl font-bold font-mono text-slate-100 mt-1">{findingsResp.total}</div>
          <div className="text-[11px] text-slate-500 mt-1">
            {scan.ml_summary?.deduplication?.duplicates_removed ?? 0} duplicates merged
          </div>
        </div>

        <div className="panel p-4">
          <div className="text-[11px] text-slate-400 uppercase tracking-wider">Critical / High</div>
          <div className="text-2xl font-bold font-mono text-red-300 mt-1">
            {(findingsResp.severity_counts.critical || 0) + (findingsResp.severity_counts.high || 0)}
          </div>
          <div className="text-[11px] text-slate-500 mt-1">
            {findingsResp.severity_counts.critical || 0} crit · {findingsResp.severity_counts.high || 0} high
          </div>
        </div>

        <div className="panel p-4">
          <div className="text-[11px] text-slate-400 uppercase tracking-wider">Similarity Clusters</div>
          <div className="text-2xl font-bold font-mono text-indigo-300 mt-1">
            {scan.ml_summary?.clustering?.cluster_count ?? 0}
          </div>
          <div className="text-[11px] text-slate-500 mt-1">TF-IDF + cosine similarity</div>
        </div>
      </div>

      {/* Analyzer Status Strip */}
      <div className="panel p-4">
        <div className="text-xs font-semibold text-slate-300 mb-2.5">Analyzer coverage</div>
        <div className="coverage-grid">
          {(scan.analyzer_statuses || []).map((st) => (
            <div
              key={st.name}
              className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-800 bg-navy-900 px-3 py-1.5 text-xs"
              title={st.message}
            >
              <span className="font-medium text-slate-200">{st.display_name}</span>
              <StatusBadge status={st.status} />
              <span className="text-slate-400 font-mono">{st.findings_count} findings · {st.duration_seconds.toFixed(2)}s</span>
              {st.status !== "completed" && <span className="break-words text-slate-400">{st.message}</span>}
            </div>
          ))}
        </div>
      </div>

      <div className="page-line"><h2>Findings · {findingsResp.filtered_total} of {findingsResp.total}</h2>
        {hasFilters && <button type="button" onClick={reset} className="text-sm hot">Clear filters</button>}</div>
      {/* Filters */}
      <div className="panel filters p-4 flex flex-col md:flex-row gap-3 md:items-center">
        <div className="relative flex-1">
          <Search className="h-4 w-4 text-slate-500 absolute left-3 top-2.5" />
          <input
            type="text"
            aria-label="Search findings" maxLength={200} value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search rule ID, title, file path, CWE..."
            className="input-dark pl-9 text-xs"
          />
        </div>
        <select
          aria-label="Severity" value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="input-dark md:w-40 text-xs"
        >
          <option value="all">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <select
          aria-label="Analyzer" value={analyzer}
          onChange={(e) => setAnalyzer(e.target.value)}
          className="input-dark md:w-44 text-xs"
        >
          <option value="all">All Analyzers</option>
          {analyzers.map((a) => (
            <option key={a} value={a}>{a}</option>
          ))}
        </select>
        <select
          aria-label="Cluster" value={clusterId === undefined ? "" : String(clusterId)}
          onChange={(e) => setClusterId(e.target.value === "" ? undefined : Number(e.target.value))}
          className="input-dark md:w-48 text-xs"
        >
          <option value="">All Clusters</option>
          {(findingsResp.clusters || []).map((c) => (
            <option key={c.cluster_id} value={c.cluster_id}>
              Cluster #{c.cluster_id} ({c.count})
            </option>
          ))}
        </select>
      </div>

      {/* Findings grouped by severity */}
      {findingsResp.filtered_total === 0 ? (
        <div className="panel p-8 text-center text-sm text-slate-400">
          {findingsResp.total ? "No findings match your filters." : completed ? "No findings reported by completed tools." : "No fully completed checks. Review coverage above."}
        </div>
      ) : (
        <div className="space-y-6">
          {SEV_ORDER.map((sev) => {
            const items = grouped[sev];
            if (!items || items.length === 0) return null;
            return (
              <div key={sev} className="space-y-3">
                <div className="flex items-center gap-2">
                  <SeverityBadge severity={sev} />
                  <span className="text-xs text-slate-400 font-mono">{items.length} finding(s)</span>
                </div>
                <div className="space-y-2.5">
                  {items.map((f) => (
                    <Link
                      key={f.id}
                      to={`/scans/${scan.id}/findings/${f.id}`}
                      className="panel p-4 block hover:border-blue-500/40 transition"
                    >
                      <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-3">
                        <div className="space-y-1.5 min-w-0">
                          <div className="flex items-center gap-2 flex-wrap">
                            <span className="text-sm font-semibold text-slate-100">{f.title}</span>
                            {f.is_secret && (
                              <span className="inline-flex items-center gap-1 rounded bg-red-500/15 border border-red-500/35 px-1.5 py-0.5 text-[10px] font-medium text-red-300">
                                <Lock className="h-2.5 w-2.5" /> Redacted Secret
                              </span>
                            )}
                            {f.duplicate_count > 1 && (
                              <span className="inline-flex items-center gap-1 rounded bg-indigo-500/15 border border-indigo-500/30 px-1.5 py-0.5 text-[10px] text-indigo-300">
                                <Layers className="h-2.5 w-2.5" /> {f.duplicate_count} merged ({f.merged_analyzers.join(", ")})
                              </span>
                            )}
                          </div>
                          <div className="text-xs font-mono text-slate-400 flex flex-wrap items-center gap-x-3 gap-y-1">
                            <span>{f.file_path}:{f.start_line}</span>
                            <span className="text-slate-600">·</span>
                            <span>{f.rule_id}</span>
                            {f.cwe_id && (
                              <>
                                <span className="text-slate-600">·</span>
                                <span className="text-blue-300">{f.cwe_id}</span>
                              </>
                            )}
                            <span className="text-slate-600">·</span>
                            <span>via {f.analyzer}</span>
                          </div>
                          <p className="text-xs text-slate-400 line-clamp-2">{f.description}</p>
                          {f.ai_explanation && (
                            <div className="mt-2 rounded-md border border-indigo-500/25 bg-indigo-500/5 px-3 py-1.5 text-[11px] text-indigo-200 flex items-start gap-2">
                              <Sparkles className="h-3.5 w-3.5 shrink-0 text-indigo-400 mt-0.5" />
                              <div>
                                <span className="font-semibold">
                                  {f.ai_explanation.is_ai_generated ? "Review guidance" : "Deterministic Fallback"}:
                                </span>{" "}
                                {f.ai_explanation.summary}
                              </div>
                            </div>
                          )}
                        </div>

                        <div className="flex lg:flex-col items-center lg:items-end gap-2 shrink-0">
                          <div className="text-right">
                            <div className="text-[10px] uppercase tracking-wider text-slate-500">
                              Risk (Heuristic)
                            </div>
                            <div className="text-base font-bold font-mono text-amber-300">
                              {f.risk_score.toFixed(2)}
                            </div>
                          </div>
                          <span className="text-xs text-blue-400 inline-flex items-center gap-1">
                            Details <ArrowRight className="h-3 w-3" />
                          </span>
                        </div>
                      </div>
                    </Link>
                  ))}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
