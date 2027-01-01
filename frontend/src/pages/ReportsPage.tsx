import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Download,
  ExternalLink,
  FileCode2,
  FileJson,
  ShieldCheck,
} from "lucide-react";
import { api } from "../lib/api";
import type { ScanSummary } from "../types/api";
import { SeverityBadge, formatRelativeDate } from "../components/Badges";

export function ReportsPage() {
  const [query, setQuery] = useState("");
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api
      .listScans(50)
      .then((list) => setScans(list.filter((s) => ["completed","partial"].includes(s.status))))
      .catch((err) => setError(err.message || "Could not fetch reports"))
      .finally(() => setLoading(false));
  }, []);

  const visible = scans.filter((s) =>
    [s.repository_owner + "/" + s.repository_name, s.branch, s.id, s.profile]
      .join(" ")
      .toLowerCase()
      .includes(query.trim().toLowerCase()),
  );
  return (
    <div className="space-y-6 reports">
      <div>
        <h1 className="text-2xl font-semibold text-slate-100">Audit reports</h1>
        <p className="text-sm text-slate-400 mt-1">
          Review completed runs from the latest 50 scans. Compare runs on the
          same branch, record decisions or export a summary.
        </p>
      </div>

      <div className="panel p-4 border-indigo-500/30 bg-indigo-950/15 text-xs text-slate-300 flex items-start gap-2.5">
        <ShieldCheck className="h-4 w-4 text-indigo-400 shrink-0 mt-0.5" />
        <span>
          Choose Review &amp; compare to print a summary without excerpts, paths
          or private notes. Check all exports before sharing.
        </span>
      </div>

      <div className="page-line">
        <input
          type="search"
          aria-label="Filter reports"
          placeholder="Repository, branch, mode or scan ID"
          className="input-dark max-w-md"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <a className="btn-secondary text-xs" href="/review/index.html">
          Open review workspace ↗
        </a>
      </div>
      {error ? (
        <div role="alert" className="panel p-5 text-red-300">
          {error}
        </div>
      ) : loading ? (
        <div className="panel p-8 text-sm text-slate-400">
          Loading available reports...
        </div>
      ) : scans.length === 0 ? (
        <div className="panel p-8 text-center space-y-3">
          <div className="text-sm text-slate-300">No completed scans yet.</div>
          <Link to="/scanner" className="btn-primary text-xs">
            Scan a Repository
          </Link>
        </div>
      ) : (
        <div
          className="panel report-list"
          role="table"
          aria-label="Completed scan reports"
        >
          <div role="row" className="report-row report-head p-4">
            <b role="columnheader">Repository and run</b>
            <b role="columnheader">Review and export</b>
          </div>
          {!visible.length && (
            <p role="status">No reports match this filter.</p>
          )}
          {visible.map((scan) => (
            <div role="row" key={scan.id} className="report-row p-4">
              <div role="cell" className="space-y-1">
                <div className="flex items-center gap-2.5 flex-wrap">
                  <Link
                    className="font-semibold hover:underline"
                    to={"/scans/" + scan.id}
                  >
                    {scan.repository_owner}/{scan.repository_name}{scan.status==="partial" && " · Partial coverage"}
                  </Link>
                  {scan.profile !== "quantum" && (
                    <SeverityBadge severity={scan.overall_severity} />
                  )}
                  {scan.progress_stage?.includes("partial") && (
                    <span className="text-xs text-amber-300">
                      Partial coverage
                    </span>
                  )}
                  <span className="text-xs font-mono text-amber-300">
                    {scan.profile === "quantum"
                      ? "Readiness only"
                      : "Risk " +
                        (scan.overall_risk_score?.toFixed(2) ?? "unscored")}
                  </span>
                </div>
                <div className="text-xs text-slate-400 font-mono">
                  {scan.branch || "Unknown branch"} · Scan {scan.id.slice(0, 8)}{" "}
                  · {scan.total_findings} findings · {scan.files_scanned} files
                  · {formatRelativeDate(scan.completed_at || scan.created_at)}
                  <div>
                    {scan.profile || "standard"} /{" "}
                    {new Date(
                      scan.completed_at || scan.created_at,
                    ).toLocaleString()}
                  </div>
                </div>
              </div>

              <div role="cell" className="flex flex-wrap gap-2">
                <a
                  className="btn-secondary text-xs"
                  href={`/review/index.html?scan=${encodeURIComponent(scan.id)}`}
                >
                  Review &amp; compare
                </a>
                <a
                  href={api.reportUrl(scan.id, "html", false)}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="btn-secondary text-xs py-1.5"
                >
                  <ExternalLink className="h-3.5 w-3.5" />
                  Preview HTML
                </a>
                <a
                  href={api.reportUrl(scan.id, "html", true)}
                  className="btn-secondary text-xs py-1.5"
                >
                  <FileCode2 className="h-3.5 w-3.5" />
                  Download HTML
                </a>
                <a
                  href={api.reportUrl(scan.id, "sarif", true)}
                  className="btn-secondary text-xs"
                  title="SARIF 2.1.0 findings without excerpts"
                >
                  SARIF
                </a>
                <a
                  href={api.reportUrl(scan.id, "sbom", true)}
                  className="btn-secondary text-xs"
                  title="CycloneDX 1.5 · imported declarations and supported lock entries"
                >
                  SBOM
                </a>
                <a
                  href={api.reportUrl(scan.id, "json", true)}
                  className="btn-primary text-xs py-1.5"
                >
                  <FileJson className="h-3.5 w-3.5" />
                  <Download className="h-3 w-3" />
                  JSON
                </a>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
