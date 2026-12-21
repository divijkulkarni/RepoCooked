import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {Furnace} from "../components/Identity";
import {
  GitBranch,
  AlertTriangle,
  ShieldAlert,
  Activity,
  ArrowRight,
  ScanSearch,
  RefreshCw,
} from "lucide-react";
import { api } from "../lib/api";
import type { DashboardSummary } from "../types/api";
import { SeverityBadge, StatusBadge, formatRelativeDate } from "../components/Badges";

const SEV_COLORS: Record<string, string> = {
  critical: "#EF4444",
  high: "#F97316",
  medium: "#F59E0B",
  low: "#38BDF8",
};

export function DashboardPage() {
  const [data, setData] = useState<DashboardSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getDashboardSummary();
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load dashboard.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  if (loading) {
    return <div className="panel p-8 text-sm text-slate-400">Loading security dashboard...</div>;
  }
  if (error || !data) {
    return (
      <div className="panel p-6 border-red-500/40 bg-red-500/5 text-sm text-red-300 space-y-3">
        <div>{error || "Unable to load dashboard data."}</div>
        <button onClick={load} className="btn-secondary text-xs">
          Retry
        </button>
      </div>
    );
  }

  const sevChartData = ["critical", "high", "medium", "low"].map((name) => ({
    name: name.charAt(0).toUpperCase() + name.slice(1),
    key: name,
    value: data.severity_distribution[name] || 0,
  }));

  const repos=data.repository_health;
  const total=sevChartData.reduce((n,row)=>n+row.value,0);
  return (<div className="space-y-6">
    <div className="page-line">
      <div><h1>Security overview</h1><p>Latest completed scan for each repository</p></div>
      <div className="actions"><button onClick={load} className="btn-secondary"><RefreshCw size={15}/>Refresh</button>
      <Link to="/scanner" className="btn-primary"><ScanSearch size={17}/> New scan</Link></div>
    </div>
    {data.total_scans===0 && <section className="panel welcome">
      <div><div className="eyebrow">First scan</div><h2>How cooked is your repository?</h2>
      <p>Start with a project you own or explore a bundled sample.</p>
      <Link to="/scanner#samples" className="btn-secondary">Browse examples <ArrowRight size={16}/></Link></div>
      <Furnace/>
    </section>}
    <section className="statline panel">
      <div><span><GitBranch/>Repositories</span><b>{data.total_repositories}</b><small>{data.completed_scans} of {data.total_scans} scans completed</small></div>
      <div><span><AlertTriangle/>Findings</span><b>{data.total_findings}</b><small>After deduplication</small></div>
      <div><span><ShieldAlert/>High priority</span><b className="hot">{data.critical_findings+data.high_findings}</b><small>{data.critical_findings} critical · {data.high_findings} high</small></div>
      <div><span><Activity/>Average risk</span><b>{data.completed_scans?data.average_risk_score.toFixed(2):"—"}</b><small>Heuristic · 0.4S + 0.3C + 0.2E + 0.1X</small></div>
    </section>
    {data.completed_scans>0 && <section className="dash-split">
      <div className="panel p-6"><h2>Severity breakdown</h2>
        <div className="meter">{sevChartData.map(row=><i key={row.key} style={{background:SEV_COLORS[row.key],flex:row.value}}/>)}</div>
        {sevChartData.map(row=><div className="legend" key={row.key}><i style={{background:SEV_COLORS[row.key]}}/>{row.name}<b>{row.value}</b><small>{total?Math.round(100*row.value/total)+"%":"—"}</small></div>)}
      </div>
      <div className="panel p-6"><h2>Languages by code size</h2>
        <div className="langbars">{data.language_distribution.map(l=><div key={l.language}><span>{l.language}</span><div><i style={{width:Math.min(100,l.percentage)+"%"}}/></div><b>{l.percentage.toFixed(1)}%</b></div>)}
        {!data.language_distribution.length && <p>No recognized source files.</p>}</div>
      </div>
    </section>}
    {repos.length>0 && <section className="panel repo-list"><h2>Repository coverage</h2>
      {repos.map(r=><Link key={r.repository_id} to={"/scans/"+r.scan_id}><div><strong>{r.name}</strong><small>{r.completed_tools ?? "—"} of {r.applicable_tools ?? r.reported_tools ?? "—"} applicable tools completed</small></div>
      <span>{r.total_findings} findings</span><SeverityBadge severity={r.severity}/><strong>Risk {r.risk_score.toFixed(2)}</strong><ArrowRight size={16}/></Link>)}
    </section>}
      {/* Recent scans Table */}
      <div className="panel overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-100">Recent scans</h2>
          <Link to="/scanner" className="text-xs text-blue-400 hover:text-blue-300 inline-flex items-center gap-1">
            New scan <ArrowRight className="h-3 w-3" />
          </Link>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-navy-900/70 text-slate-400 uppercase tracking-wider text-[11px]">
              <tr>
                <th className="px-5 py-3">Repository</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Language</th>
                <th className="px-4 py-3">Findings</th>
                <th className="px-4 py-3">Risk (Heuristic)</th>
                <th className="px-4 py-3">Created</th>
                <th className="px-5 py-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {data.recent_scans.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-5 py-8 text-center text-slate-500">
                    No scans recorded yet.
                  </td>
                </tr>
              ) : (
                data.recent_scans.map((scan) => (
                  <tr key={scan.id} className="hover:bg-slate-800/30">
                    <td className="px-5 py-3 font-medium text-slate-200">
                      {scan.repository_owner}/{scan.repository_name}<div className="text-slate-400">{scan.branch || "—"}</div>
                    </td>
                    <td className="px-4 py-3">
                      <StatusBadge status={scan.status} />
                      {scan.progress_stage.includes("partial") && <div className="text-amber-300 mt-1">Partial coverage</div>}
                    </td>
                    <td className="px-4 py-3 text-slate-400">
                      {scan.detected_languages?.primary_language || "—"}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-200">{scan.total_findings}</td>
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-slate-200">
                          {scan.status === "completed" ? scan.overall_risk_score.toFixed(2) : "—"}
                        </span>
                        {scan.status === "completed" && <SeverityBadge severity={scan.overall_severity} />}
                      </div>
                    </td>
                    <td className="px-4 py-3 text-slate-400">{formatRelativeDate(scan.created_at)}</td>
                    <td className="px-5 py-3 text-right">
                      <Link
                        to={`/scans/${scan.id}`}
                        className="text-blue-400 hover:text-blue-300 font-medium"
                      >
                        Inspect
                      </Link>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
