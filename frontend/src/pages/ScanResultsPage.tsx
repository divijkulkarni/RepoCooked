import React, { useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { AlertCircle, Download, GitBranch } from "lucide-react";
import { Distribution, Ring } from "../components/Metrics";
import { Investigation } from "../components/Investigation";
import { api } from "../lib/api";
import type { Finding, FindingListResponse, ScanDetail } from "../types/api";
import { StatusBadge } from "../components/Badges";

const SEV_ORDER = ["critical", "high", "medium", "low"] as const;

export function ScanResultsPage() {
  const { scanId } = useParams<{ scanId: string }>();
  const [scan, setScan] = useState<ScanDetail | null>(null);
  const [findingsResp, setFindingsResp] = useState<FindingListResponse | null>(
    null,
  );
  const [severity, setSeverity] = useState("all");
  const [analyzer, setAnalyzer] = useState("all");
  const [hideDismissed, setHideDismissed] = useState(false);
  const [search, setSearch] = useState("");
  const [clusterId, setClusterId] = useState<number | undefined>(undefined);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [classification, classify] = useState("all");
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
        const [detail, rows] = await Promise.all([
          api.getScan(id),
          api.getFindings(id, {
            severity,
            analyzer,
            search,
            cluster_id: clusterId,
          }),
        ]);
        if (!live) return;
        setScan(detail);

        setFindingsResp(rows);
        if (["queued", "running"].includes(detail.status)) {
          timer = window.setTimeout(() => load(id), 2500);
        }
      } catch (err) {
        if (live)
          setError(err instanceof Error ? err.message : "Could not load scan.");
      } finally {
        if (live) {
          setLoading(false);
          setFiltering(false);
        }
      }
    }
    timer = window.setTimeout(() => load(scanId), 180);
    return () => {
      live = false;
      window.clearTimeout(timer);
    };
  }, [scanId, severity, analyzer, search, clusterId, revision]);

  const grouped = useMemo(() => {
    const map: Record<string, Finding[]> = {
      critical: [],
      high: [],
      medium: [],
      low: [],
    };
    for (const f of findingsResp?.findings || []) {
      if (hideDismissed && f.actionable === false) continue;
      const k = map[f.severity] ? f.severity : "low";
      map[k].push(f);
    }
    return map;
  }, [findingsResp, hideDismissed]);

  const all = useMemo(() => SEV_ORDER.flatMap((k) => grouped[k]), [grouped]);
  const rows = useMemo(
    () =>
      all.filter(
        (x) => classification === "all" || x.category === classification,
      ),
    [all, classification],
  );
  if (loading)
    return (
      <div role="status" className="panel skeleton p-8">
        Loading scan results...
      </div>
    );
  if (error || !scan || !findingsResp) {
    return (
      <div className="panel p-6 border-red-500/40 bg-red-500/10 text-sm text-red-300 flex items-center gap-2">
        <AlertCircle className="h-4 w-4" />
        {error || "Scan not found."}
        <button
          className="btn-secondary"
          onClick={() => {
            setLoading(true);
            retry((v) => v + 1);
          }}
        >
          Retry
        </button>
      </div>
    );
  }

  if (
    scan.profile === "quantum" &&
    !["queued", "running"].includes(scan.status)
  )
    return (
      <section className="panel p-5">
        <h1>Quantum Readiness</h1>
        <p>{scan.progress_stage}</p>
        {["completed","partial"].includes(scan.status) && (
          <Link
            className="btn-primary"
            to={"/quantum/overview?scan=" + scan.id}
          >
            Open inventory
          </Link>
        )}
        {scan.error_message && <p role="alert">{scan.error_message}</p>}
      </section>
    );
  const exposure = scan.intelligence_summary?.exposure;
  const delta = scan.intelligence_summary?.incremental;
  const applicable = scan.analyzer_statuses.filter(
    (a) => !["skipped", "not_applicable"].includes(a.status),
  ).length;
  const completed = scan.analyzer_statuses.filter(
    (a) => a.status === "completed",
  ).length;
  const analyzers = Array.from(
    new Set([
      ...Object.keys(findingsResp.analyzer_counts || {}),
      ...scan.analyzer_statuses
        .filter((t) => t.findings_count > 0)
        .map((t) => t.name),
      ...(analyzer === "all" ? [] : [analyzer]),
    ]),
  );
  const hasFilters =
    hideDismissed ||
    classification !== "all" ||
    !!search ||
    analyzer !== "all" ||
    severity !== "all" ||
    clusterId !== undefined;
  const reset = () => {
    classify("all");
    setHideDismissed(false);
    setSearch("");
    setAnalyzer("all");
    setSeverity("all");
    setClusterId(undefined);
  };

  const partial = scan.analyzer_statuses.filter(
    (a) => !["skipped", "not_applicable", "completed"].includes(a.status),
  );
  const running = ["queued", "running"].includes(scan.status);
  return (
    <div className="results">
      <div className="page-line">
        <div>
          <div className="row">
            <h1>
              {scan.repository_owner} / {scan.repository_name}
            </h1>
            <span className="tag">
              <GitBranch size={15} />
              {scan.branch || "pending"}
            </span>
            {scan.status !== "completed" && (
              <StatusBadge status={scan.status} />
            )}
          </div>
          <div className="row dim scan-meta">
            <span>{scan.files_scanned} files</span>
            <span>
              {scan.duration_seconds != null
                ? scan.duration_seconds.toFixed(2) + "s"
                : "Duration pending"}
            </span>
            <span>
              {scan.profile === "comprehensive" ? "Comprehensive" : "Standard"}
            </span>
            <span>
              {delta?.mode === "full"
                ? "Full scan"
                : delta?.mode === "verify"
                  ? "Verify reuse"
                  : delta?.mode === "auto"
                    ? "Auto reuse"
                    : delta?.mode || "Standard"}
            </span>
            <Link to={"/scans/" + scan.id + "/intelligence"}>Intelligence</Link>
            {scan.profile === "comprehensive" &&
              ["completed","partial"].includes(scan.status) && (
                <Link to={"/quantum/overview?scan=" + scan.id}>
                  Quantum Readiness
                </Link>
              )}
          </div>
        </div>
        {!running && (
          <details className="export">
            <summary className="btn-primary">
              <Download size={17} />
              Export report
            </summary>
            <div className="panel">
              {(["html", "json", "sarif", "sbom"] as const).map((format) => (
                <a key={format} href={api.reportUrl(scan.id, format, true)}>
                  {format.toUpperCase()} report
                </a>
              ))}
              <a href={"/review/index.html?scan=" + scan.id}>
                Review &amp; compare
              </a>
            </div>
          </details>
        )}
      </div>
      {running ? (
        <div className="panel p-5">
          <h2>{scan.progress_stage}</h2>
          <progress
            className="my-4 w-full"
            max={100}
            value={scan.progress_percent || undefined}
          />
          <button
            className="btn-secondary"
            onClick={() =>
              api
                .cancelScan(scan.id)
                .then(() => retry((n) => n + 1))
                .catch((e) => setError(e.message))
            }
          >
            Cancel scan
          </button>
        </div>
      ) : (
        <>
          {["failed", "cancelled"].includes(scan.status) && (
            <p role="alert" className="empty">
              {scan.error_message || scan.status}
            </p>
          )}
          <section className="summary-strip panel">
            <div>
              <h2>Unique findings</h2>
              <strong>{scan.total_findings ?? findingsResp.total}</strong>
              <p>
                {scan.ml_summary?.deduplication?.duplicates_removed ?? 0}{" "}
                duplicates merged
              </p>
            </div>
            <Distribution
              counts={scan.severity_counts || findingsResp.severity_counts}
              onPick={(s) => setSeverity(severity === s ? "all" : s)}
            />
            <div>
              <h2>Analyzer coverage</h2>
              <div className="row">
                <Ring n={completed} total={applicable} />
                <div>
                  <b>
                    {completed}/{applicable}
                  </b>
                  <p>
                    {partial.length
                      ? partial[0].name + " " + partial[0].status
                      : applicable
                        ? "Applicable checks"
                        : "No applicable checks"}
                  </p>
                </div>
              </div>
            </div>
          </section>
          <div className="riskline">
            <span>
              Raw heuristic risk{" "}
              <b>
                {completed ? (scan.overall_risk_score?.toFixed(2) ?? "—") : "—"}
              </b>
            </span>
            <span>
              Contextual exposure{" "}
              <b>{exposure?.score?.toFixed(2) ?? "Unscored"}</b>
            </span>
            <a href="#coverage">Coverage &amp; comparison ↓</a>
          </div>
          {(partial.length > 0 ||
            !!scan.intelligence_summary?.skipped_files) && (
            <p className="warning">
              Incomplete coverage ·{" "}
              {partial.map((a) => a.display_name + " " + a.status).join(", ")}{" "}
              {scan.intelligence_summary?.skipped_files
                ? scan.intelligence_summary.skipped_files +
                  " files excluded before analysis"
                : ""}
            </p>
          )}
          <Investigation
            rows={rows}
            active={hasFilters}
            reset={reset}
            search={search}
            setSearch={setSearch}
            busy={filtering}
            refresh={() => retry((v) => v + 1)}
            empty={
              findingsResp.total
                ? "No findings match your filters."
                : completed
                  ? "No findings reported by completed tools."
                  : "No fully completed checks. Review coverage."
            }
            filters={
              <>
                <select
                  aria-label="Classification"
                  className="input-dark"
                  value={classification}
                  onChange={(e) => classify(e.target.value)}
                >
                  <option value="all">All categories</option>
                  {Array.from(
                    new Set([
                      ...findingsResp.findings.map((f) => f.category),
                      classification,
                    ]),
                  )
                    .filter((k) => k && k !== "all")
                    .map((k) => (
                      <option key={k}>{k}</option>
                    ))}
                </select>
                <select
                  aria-label="Severity"
                  value={severity}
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
                  aria-label="Analyzer"
                  value={analyzer}
                  onChange={(e) => setAnalyzer(e.target.value)}
                  className="input-dark md:w-44 text-xs"
                >
                  <option value="all">All Analyzers</option>
                  {analyzers.map((a) => (
                    <option key={a} value={a}>
                      {a}
                    </option>
                  ))}
                </select>
                <select
                  aria-label="Cluster"
                  value={clusterId === undefined ? "" : String(clusterId)}
                  onChange={(e) =>
                    setClusterId(
                      e.target.value === ""
                        ? undefined
                        : Number(e.target.value),
                    )
                  }
                  className="input-dark md:w-48 text-xs"
                >
                  <option value="">All Clusters</option>
                  {(findingsResp.clusters || []).map((c) => (
                    <option key={c.cluster_id} value={c.cluster_id}>
                      Cluster #{c.cluster_id} ({c.count})
                    </option>
                  ))}
                </select>
                <p className="text-xs text-slate-400">
                  {findingsResp.feedback_active
                    ? `Ranked within severity using ${findingsResp.feedback_count} labeled findings and heuristic risk.`
                    : `Sorted by risk within severity. Feedback ranking needs 20 distinct labels, including 5 of each kind. Current total: ${findingsResp.feedback_count}.`}
                </p>
                {/* Findings grouped by severity */}
                <label className="flex gap-2 items-center text-sm my-3">
                  <input
                    type="checkbox"
                    checked={hideDismissed}
                    onChange={(e) => setHideDismissed(e.target.checked)}
                  />
                  Hide dismissed findings (
                  {
                    findingsResp.findings.filter((f) => f.actionable === false)
                      .length
                  }
                  )
                </label>
              </>
            }
          />
        </>
      )}
      <section className="space-y-3" id="coverage">
        <h2>Coverage &amp; comparison</h2>
        <p className="dim">
          {scan.ml_summary?.clustering?.cluster_count ?? 0} similarity clusters
          · TF-IDF + cosine similarity · Raw risk = 0.4S + 0.3C + 0.2E + 0.1X
        </p>
        {delta && (
          <section className="panel p-4 text-xs space-y-2">
            <h2 className="text-sm font-semibold">
              Snapshot comparison · {delta.mode}
            </h2>
            {delta.baseline ? (
              <div>
                Imported files · {delta.added} added · {delta.modified} modified
                · {delta.deleted} removed · {delta.unchanged} unchanged
              </div>
            ) : (
              <p>No earlier snapshot available for comparison.</p>
            )}
            {!Object.keys(delta.tools).length && (
              <p className="text-slate-400">No cached analyzer output used.</p>
            )}
            {Object.entries(delta.tools).map(([tool, row]) => (
              <p
                key={tool}
                className={
                  row.verified === false ? "text-amber-300" : "text-slate-300"
                }
              >
                {tool} · {row.reused_findings} cached findings{" "}
                {row.verified === true
                  ? "· matched full scan"
                  : row.verified === false
                    ? "· mismatch, full result retained"
                    : ""}
              </p>
            ))}
          </section>
        )}
        {scan.status === "failed" && (
          <div role="alert" className="text-red-300">
            {scan.error_message || "Scan failed"}
          </div>
        )}
        <section className="panel p-4 text-sm text-slate-300 flex flex-wrap justify-between gap-3">
          <div>
            {completed} of {applicable} applicable tools completed ·{" "}
            {scan.analyzer_statuses.length - applicable} excluded or
            inapplicable
            {!!scan.intelligence_summary?.skipped_files && (
              <p className="text-amber-300">
                {scan.intelligence_summary.skipped_files} files excluded before
                analysis.{" "}
                {Object.entries(scan.intelligence_summary.skipped_reasons ?? {})
                  .map(
                    ([reason, count]) =>
                      reason.replace(/_/g, " ") + " (" + count + ")",
                  )
                  .join(", ")}
              </p>
            )}
            {completed < applicable && (
              <p className="text-amber-300">
                Incomplete coverage. Review partial results and missing checks
                below.
              </p>
            )}
          </div>
          {["completed","partial"].includes(scan.status) && (
            <a
              className="btn-secondary text-xs"
              href={`/review/index.html?scan=${encodeURIComponent(scan.id)}`}
            >
              Review &amp; compare
            </a>
          )}
        </section>
        {exposure && (
          <section className="panel p-4 text-sm break-words">
            <h2 className="font-semibold">
              Contextual exposure {exposure.score?.toFixed(2) ?? "Unscored"}{" "}
              {exposure.severity}
            </h2>
            <p>
              Review estimate based on file context. Credentials keep full
              weight. Original severities and raw risk remain visible.
            </p>
            <p className="text-slate-400">
              {Object.entries(exposure.counts)
                .map(([label, n]) => label + " " + n)
                .join(" / ")}
            </p>
            {!!exposure.groups.length && (
              <details className="mt-2">
                <summary>
                  Repeated findings by context (up to 30 groups)
                </summary>
                {exposure.groups.map((g, i) => (
                  <p key={i} className="break-all">
                    {g.count} | {g.context} | {g.analyzer} | {g.rule} |{" "}
                    {g.severity}
                  </p>
                ))}
              </details>
            )}
          </section>
        )}
        {/* Analyzer Status Strip */}
        <div className="panel p-4">
          <div className="text-xs font-semibold text-slate-300 mb-2.5">
            Analyzer coverage
          </div>
          <div className="coverage-grid">
            {(scan.analyzer_statuses || []).map((st) => (
              <div
                key={st.name}
                className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-800 bg-navy-900 px-3 py-1.5 text-xs"
              >
                <span className="font-medium text-slate-200">
                  {st.display_name}
                </span>
                <StatusBadge status={st.status} />
                <span className="text-slate-400 font-mono">
                  {st.findings_count} findings ·{" "}
                  {st.duration_seconds.toFixed(2)}s
                </span>
                {st.diagnostics?.queue_wait_ms != null && (
                  <span>
                    Queue {st.diagnostics.queue_wait_ms} ms · Execution{" "}
                    {st.diagnostics.execution_ms} ms
                  </span>
                )}
                {st.status !== "completed" && (
                  <span className="break-words text-slate-400">
                    {st.message}
                  </span>
                )}
              </div>
            ))}
          </div>
        </div>
      </section>
    </div>
  );
}
