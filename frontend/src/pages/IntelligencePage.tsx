import React, { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
} from "recharts";
import { Folder, FolderOpen, FileCode, ChevronRight, ChevronDown, AlertTriangle, Package } from "lucide-react";
import { api } from "../lib/api";
import type { ScanDetail, ScanSummary, TreeNode } from "../types/api";
import { SeverityBadge } from "../components/Badges";

function DirectoryTreeView({ node, depth = 0 }: { node: TreeNode; depth?: number }) {
  const [expanded, setExpanded] = useState(depth < 2);
  if (node.type === "file") {
    return (
      <div
        className="flex items-center gap-2 py-1 text-xs font-mono text-slate-300 hover:bg-slate-800/40 rounded px-2"
        style={{ paddingLeft: `${depth * 14 + 8}px` }}
      >
        <FileCode className="h-3.5 w-3.5 text-slate-500 shrink-0" />
        <span className="truncate">{node.name}</span>
      </div>
    );
  }
  return (
    <div>
      <button
        type="button"
        onClick={() => setExpanded((v) => !v)}
        className="w-full flex items-center gap-1.5 py-1 text-xs font-mono text-slate-200 hover:bg-slate-800/40 rounded px-2 text-left"
        style={{ paddingLeft: `${depth * 14 + 4}px` }}
      >
        {expanded ? (
          <ChevronDown className="h-3.5 w-3.5 text-slate-500 shrink-0" />
        ) : (
          <ChevronRight className="h-3.5 w-3.5 text-slate-500 shrink-0" />
        )}
        {expanded ? (
          <FolderOpen className="h-3.5 w-3.5 text-blue-400 shrink-0" />
        ) : (
          <Folder className="h-3.5 w-3.5 text-blue-400 shrink-0" />
        )}
        <span>{node.name}</span>
      </button>
      {expanded &&
        node.children?.map((child) => (
          <DirectoryTreeView key={child.path || child.name} node={child} depth={depth + 1} />
        ))}
    </div>
  );
}

export function IntelligencePage() {
  const { scanId: paramScanId } = useParams<{ scanId?: string }>();
  const navigate = useNavigate();
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [selectedId, setSelectedId] = useState<string>(paramScanId || "");
  const [detail, setDetail] = useState<ScanDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .listScans(30)
      .then((list) => {
        const completed = list.filter((s) => s.status === "completed");
        setScans(completed);
        if (!paramScanId && completed.length > 0) {
          setSelectedId(completed[0].id);
        }
      })
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load scans."))
      .finally(() => setLoading(false));
  }, [paramScanId]);

  useEffect(() => {
    if (paramScanId) setSelectedId(paramScanId);
  }, [paramScanId]);

  useEffect(() => {
    if (!selectedId) return;
    let live = true;
    setDetail(null);
    setError(null);
    api.getScan(selectedId).then(data => { if (live) setDetail(data); }).catch((err) => {
      if (!live) return;
      setDetail(null);
      setError(err instanceof Error ? err.message : "Failed to load scan intelligence.");
    });
    return () => { live = false; };
  }, [selectedId]);

  if (loading) return <div className="panel p-8 text-sm text-slate-400">Loading repository intelligence...</div>;

  if (error && scans.length === 0) {
    return <div className="panel p-6 text-sm text-red-300">{error}</div>;
  }

  if (scans.length === 0) {
    return (
      <div className="panel p-8 text-center space-y-3">
        <div className="text-sm text-slate-300">No completed scans available for intelligence inspection.</div>
        <Link to="/scanner" className="btn-primary text-xs">Run Your First Scan</Link>
      </div>
    );
  }

  const ast = detail?.intelligence_summary?.ast_summary;
  const deps = detail?.intelligence_summary?.dependencies;
  const tree = detail?.intelligence_summary?.directory_tree?.tree;
  const clusters = detail?.ml_summary?.clustering?.clusters || [];
  const anomaly = detail?.ml_summary?.anomaly_detection;
  const groups = detail?.intelligence_summary?.source_groups;
  const langDist = (groups ? groups.application?.languages : detail?.detected_languages)?.distribution || [];

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-slate-100">Repository intelligence</h1>
          <p className="text-sm text-slate-400 mt-1">
            Explore application code, library files and dependencies for a completed scan.
          </p>
        </div>
        <select
          aria-label="Current scan" value={selectedId}
          onChange={(e) => {
            setSelectedId(e.target.value);
            navigate(`/scans/${e.target.value}/intelligence`);
          }}
          className="input-dark sm:w-72 text-xs font-mono"
        >
          {scans.map((s) => (
            <option key={s.id} value={s.id}>
              {s.repository_owner}/{s.repository_name} ({s.id.slice(0, 6)})
            </option>
          ))}
        </select>
      </div>

      {error && <p role="alert" className="text-red-300">{error}</p>}
      {!detail && !error && <p role="status">Loading metrics…</p>}
      {detail && (
        <>
          {groups && <section className="panel p-5 space-y-3">
            <h2 className="font-semibold">Source breakdown</h2>
            <p className="text-xs text-slate-400">File names, paths and headers suggest ownership. Complexity covers up to 250 parsed files, starting with application code. Findings include every group.</p>
            <div className="overflow-x-auto"><table className="w-full text-sm text-left whitespace-nowrap">
              <thead className="text-slate-400"><tr>{["Group","Files","Parsed","Lines","Complexity","Findings","Code bytes by language"].map(h => <th key={h} className="pr-5 py-2">{h}</th>)}</tr></thead>
              <tbody>{Object.entries(groups).map(([name, g]) => <tr className="border-t border-slate-800" key={name}>
                <td className="py-3 pr-5 capitalize text-sky-300">{name.replace("_"," ")}</td>
                {[g.files,g.parsed,g.loc,g.complexity,g.findings].map((n,i) => <td key={i} className="pr-5 font-mono">{n}</td>)}
                <td>{g.languages?.distribution?.map(d => d.language+" "+d.percentage+"%").join(" · ") || "—"}</td>
              </tr>)}</tbody>
            </table></div>
            <details><summary className="cursor-pointer text-sm text-sky-300">Inspect file classifications</summary>
              <div className="max-h-60 overflow-auto mt-2">{Object.entries(detail.intelligence_summary.file_origins || {}).map(([path,o]) =>
                <div key={path} className="text-xs py-2 border-t border-slate-800 break-all"><span className="text-sky-300">{o.kind.replace("_"," ")}</span> · {path} · {o.reason}</div>)}</div>
            </details>
            <p className="text-xs text-slate-400">The language chart, syntax metrics and outliers below cover application files only. Dependencies and the file tree cover the whole imported snapshot.</p>
          </section>}
          <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
            {[
              ["Tree-sitter / processed files", `${ast?.files_tree_sitter_parsed ?? 0} / ${ast?.files_parsed ?? 0}`],
              ["Non-Empty LOC", String(ast?.total_non_empty_loc ?? 0)],
              ["Functions Found", String(ast?.total_functions ?? 0)],
              ["Classes / Structs", String(ast?.total_classes ?? 0)],
              ["Declared Deps", String(deps?.total ?? 0)],
            ].map(([label, val]) => (
              <div key={label} className="panel p-4">
                <div className="text-[11px] text-slate-400 uppercase tracking-wider">{label}</div>
                <div className="text-2xl font-bold font-mono text-slate-100 mt-1">{val}</div>
              </div>
            ))}
          </div>

          <div className="grid lg:grid-cols-12 gap-6">
            {/* Language Chart */}
            <div className="panel p-5 lg:col-span-6">
              <h2 className="text-sm font-semibold text-slate-100 mb-4">Language share by code bytes</h2>
              {langDist.length > 0 ? (
                <div className="h-56">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={langDist}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                      <XAxis dataKey="language" stroke="#94a3b8" fontSize={12} />
                      <YAxis stroke="#94a3b8" fontSize={12} unit="%" />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: "#0f172a",
                          border: "1px solid #334155",
                          borderRadius: "8px",
                          fontSize: "12px",
                        }}
                      />
                      <Bar dataKey="percentage" fill="#ff782c" radius={[6, 6, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <div className="text-xs text-slate-500">No source languages detected.</div>
              )}
              {ast?.loaded_grammars && (
                <div className="text-[11px] text-slate-500 mt-3">
                  Loaded Tree-sitter grammars: <span className="font-mono">{ast.loaded_grammars.join(", ")}</span>
                </div>
              )}
            </div>

            {/* File tree */}
            <div className="panel p-5 lg:col-span-6">
              <div className="flex items-center justify-between mb-3">
                <h2 className="text-sm font-semibold text-slate-100">File tree</h2>
                <span className="text-[11px] text-slate-500">
                  {detail.intelligence_summary?.directory_tree?.total_files ?? 0} files
                </span>
              </div>
              <div className="max-h-64 overflow-y-auto rounded-lg bg-navy-950 border border-slate-800 p-2">
                {tree ? <DirectoryTreeView node={tree} /> : <div className="text-xs text-slate-500 p-2">Unavailable</div>}
              </div>
            </div>
          </div>

          {/* Similarity Clusters */}
          <div className="panel p-5 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-slate-100">Related findings</h2>
                <p className="text-xs text-slate-400">
                  {detail.ml_summary?.clustering?.method || "scikit-learn TF-IDF + cosine similarity"} (threshold{" "}
                  {detail.ml_summary?.clustering?.similarity_threshold ?? 0.45})
                </p>
              </div>
              <Link to={`/scans/${detail.id}`} className="text-xs text-blue-400 hover:underline">
                View findings list
              </Link>
            </div>
            {clusters.length === 0 ? (
              <div className="text-xs text-slate-500">No clusters formed.</div>
            ) : (
              <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-3">
                {clusters.slice(0, 12).map((c) => (
                  <div key={c.cluster_id} className="rounded-lg border border-slate-800 bg-navy-900/70 p-3.5 space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[11px] font-mono text-indigo-300">Cluster #{c.cluster_id}</span>
                      <SeverityBadge severity={c.max_severity} />
                    </div>
                    <div className="text-xs font-medium text-slate-100 line-clamp-2">{c.label}</div>
                    <div className="text-[11px] text-slate-400">
                      {c.count} finding(s) · {c.files.length} file(s) · {c.analyzers.join(", ")}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Experimental Isolation Forest Anomaly Detection */}
          <div className="panel p-5 space-y-3">
            <div className="flex items-center justify-between flex-wrap gap-2">
              <div className="flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 text-amber-400" />
                <h2 className="text-sm font-semibold text-slate-100">
                  Experimental Anomaly Detection (Isolation Forest)
                </h2>
              </div>
              <span className="text-[10px] uppercase tracking-wider px-2 py-0.5 rounded bg-amber-500/10 border border-amber-500/30 text-amber-300">
                Unsupervised · Experimental
              </span>
            </div>
            <p className="text-xs text-slate-400">{anomaly?.message}</p>
            {(anomaly?.anomalous_files?.length || 0) > 0 && (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="py-2 pr-4">File</th>
                      <th className="py-2 px-3">Outlier Score</th>
                      <th className="py-2 px-3">LOC</th>
                      <th className="py-2 px-3">Complexity Proxy</th>
                      <th className="py-2 px-3">Findings</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {anomaly!.anomalous_files.map((item) => (
                      <tr key={item.file_path}>
                        <td className="py-2 pr-4 font-mono text-slate-200">{item.file_path}</td>
                        <td className="py-2 px-3 font-mono text-amber-300">{item.anomaly_score.toFixed(4)}</td>
                        <td className="py-2 px-3 font-mono text-slate-300">{item.loc}</td>
                        <td className="py-2 px-3 font-mono text-slate-300">{item.complexity_proxy}</td>
                        <td className="py-2 px-3 font-mono text-slate-200">{item.finding_count}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Dependencies */}
          <div className="panel p-5 space-y-3">
            <div className="flex items-center gap-2">
              <Package className="h-4 w-4 text-blue-400" />
              <h2 className="text-sm font-semibold text-slate-100">Dependencies</h2>
            </div>
            {!deps || deps.items.length === 0 ? (
              <div className="text-xs text-slate-500">No dependency manifests parsed.</div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="py-2 pr-4">Package</th>
                      <th className="py-2 px-3">Version</th>
                      <th className="py-2 px-3">Ecosystem</th>
                      <th className="py-2 px-3">Manifest</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {deps.items.slice(0, 40).map((d, idx) => (
                      <tr key={`${d.manifest}-${d.name}-${idx}`}>
                        <td className="py-2 pr-4 font-mono text-slate-200">{d.name}</td>
                        <td className="py-2 px-3 font-mono text-slate-400">{d.version}</td>
                        <td className="py-2 px-3 text-slate-300">{d.ecosystem}</td>
                        <td className="py-2 px-3 font-mono text-slate-500">{d.manifest}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
