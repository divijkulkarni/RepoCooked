import React, { useEffect, useState } from "react";
import { CheckCircle2, XCircle, Cpu, Lock, Database } from "lucide-react";
import { api } from "../lib/api";
import type { SettingsStatus } from "../types/api";

export function SettingsPage() {
  const [status, setStatus] = useState<SettingsStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .getSettingsStatus()
      .then(setStatus)
      .catch((err) =>
        setError(
          err instanceof Error
            ? err.message
            : "Failed to fetch settings status.",
        ),
      )
      .finally(() => setLoading(false));
  }, []);

  if (loading)
    return (
      <div className="panel p-8 text-sm text-slate-400">
        Loading platform status...
      </div>
    );
  if (!status)
    return (
      <div className="panel p-6 text-sm text-red-300">
        {error || "Failed to fetch settings status."}
      </div>
    );

  return (
    <div className="space-y-6 preferences">
      <div>
        <h1 className="text-2xl font-semibold text-slate-100">
          Workspace settings
        </h1>
        <p className="text-sm text-slate-400 mt-1">
          Check which tools are available and what data stays on this machine.
        </p>
      </div>

      <nav aria-label="Settings sections" className="row">
        <a href="#providers" className="btn-secondary">
          Providers and privacy
        </a>
        <a href="#benchmark" className="btn-secondary">
          Benchmark
        </a>
        <a href="#tools" className="btn-secondary">
          Diagnostics
        </a>
      </nav>
      <div id="providers" className="grid md:grid-cols-2 gap-5">
        <div className="panel p-5 space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <Cpu className="h-4 w-4 text-indigo-400" />
            AI provider
          </div>
          <div className="space-y-2 text-xs">
            <div className="flex justify-between">
              <span className="text-slate-400">Configured Provider</span>
              <span className="font-mono text-slate-200">
                {status.ai_provider_configured}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">API Key Present</span>
              <span
                className={
                  status.ai_key_present ? "text-emerald-400" : "text-amber-300"
                }
              >
                {status.ai_key_present
                  ? "Yes (configured via env)"
                  : "No — deterministic fallback active"}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">Effective Mode</span>
              <span className="font-mono text-slate-200">
                {status.effective_ai_provider}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">Auto-Explain Top Findings</span>
              <span className="font-mono text-slate-200">
                {status.ai_max_auto_explain}
              </span>
            </div>
          </div>
          <p className="text-[11px] text-slate-500 pt-2 border-t border-slate-800">
            {status.ai_provider_configured === "groq"
              ? "Groq receives rule metadata only. Key presence does not verify API access. Generate an explanation to check the response."
              : "Use Start-Groq.py for a session key or configure your preferred provider in the backend environment."}
          </p>
        </div>

        <div className="panel p-5 space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <Database className="h-4 w-4 text-blue-400" />
            Workspace activity
          </div>
          <div className="space-y-2 text-xs">
            <div className="flex justify-between">
              <span className="text-slate-400">Database Dialect</span>
              <span className="font-mono text-slate-200">
                {status.database_dialect}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">GitHub API Token</span>
              <span
                className={
                  status.github_app_enabled || status.github_token_present
                    ? "text-emerald-400"
                    : "text-slate-400"
                }
              >
                {status.github_app_enabled
                  ? "GitHub App"
                  : status.github_token_present
                    ? "Configured"
                    : "Not set (unauthenticated rate limit)"}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">Repositories Tracked</span>
              <span className="font-mono text-slate-200">
                {status.usage.repositories}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">Scans Recorded</span>
              <span className="font-mono text-slate-200">
                {status.usage.scans}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">Findings Stored</span>
              <span className="font-mono text-slate-200">
                {status.usage.findings}
              </span>
            </div>
          </div>
        </div>
      </div>

      <section id="benchmark" className="panel p-5 space-y-3">
        <h2 className="font-semibold">Local benchmark</h2>
        <p className="text-sm text-slate-400">
          From the project folder, run{" "}
          <code className="text-sky-300">python launch.py --benchmark</code> in
          another terminal and refresh this page.
        </p>
        <p className="text-xs text-slate-400">
          Synthetic Python cases measure selected rule matches only. Each tool
          has its own applicable cases. A dash means unavailable or undefined.
        </p>
        {status.benchmark && (
          <>
            <p className="text-xs text-slate-400">
              {status.benchmark.suite} ·{" "}
              {new Date(status.benchmark.generated).toLocaleString()}
            </p>
            <div
              tabIndex={0}
              role="region"
              aria-label="Benchmark results"
              className="overflow-x-auto"
            >
              <table className="w-full text-sm text-left whitespace-nowrap">
                <thead>
                  <tr>
                    {[
                      "Tool",
                      "Cases",
                      "TP / FP / TN / FN",
                      "Precision",
                      "Recall",
                      "F1",
                      "False positive rate",
                      "Time",
                    ].map((h) => (
                      <th className="pr-4 pb-2 text-slate-400" key={h}>
                        {h}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {status.benchmark.rows.map((r) => (
                    <tr className="border-t border-slate-800" key={r.tool}>
                      <td className="pr-4 py-3 text-sky-300">
                        {r.tool} · {r.status}
                      </td>
                      <td>{r.cases?.length ?? "—"}</td>
                      <td>
                        {r.cases ? [r.tp, r.fp, r.tn, r.fn].join(" / ") : "—"}
                      </td>
                      {[r.precision, r.recall, r.f1, r.fpr].map((v, i) => (
                        <td key={i}>
                          {v == null ? "—" : (v * 100).toFixed(1) + "%"}
                        </td>
                      ))}
                      <td>{r.seconds}s</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {status.benchmark.rows.map(
              (r) =>
                r.cases && (
                  <details key={r.tool}>
                    <summary className="cursor-pointer text-sm text-sky-300">
                      {r.tool} · inspect labels
                    </summary>
                    {r.cases.map((c) => (
                      <p
                        key={c.file}
                        className={
                          c.expected === c.detected
                            ? "text-xs text-slate-400"
                            : "text-xs text-amber-300"
                        }
                      >
                        {c.file} · {c.rule} · expected{" "}
                        {c.expected ? "match" : "clear"} · observed{" "}
                        {c.detected ? "match" : "clear"}
                      </p>
                    ))}
                  </details>
                ),
            )}
          </>
        )}
      </section>
      {/* Analyzer Availability */}
      <div className="panel p-5 space-y-3">
        <h2 className="text-sm font-semibold text-slate-100" id="tools">
          Analyzer diagnostics
        </h2>
        <p className="text-xs text-slate-400">
          Ready means that the version command returned successfully. Each
          report lists the checks that actually completed.
        </p>
        <div
          tabIndex={0}
          role="region"
          aria-label="Analyzer diagnostics"
          className="overflow-x-auto"
        >
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2 pr-4">Analyzer</th>
                <th className="py-2 px-3 whitespace-nowrap">Status</th>
                <th className="py-2 px-3">Version</th>
                <th className="py-2 px-3">Target Languages</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {status.analyzers.map((a) => (
                <tr key={a.name}>
                  <td className="py-2.5 pr-4 font-medium text-slate-200">
                    {a.display_name}
                  </td>
                  <td className="py-2.5 px-3">
                    {a.available ? (
                      <span className="inline-flex items-center gap-1 text-emerald-400">
                        <CheckCircle2 className="h-3.5 w-3.5" /> Ready
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-slate-400">
                        <XCircle className="h-3.5 w-3.5" /> Unavailable
                      </span>
                    )}
                  </td>
                  <td className="py-2.5 px-3 font-mono whitespace-nowrap text-slate-400">
                    {a.version || "—"}
                  </td>
                  <td className="py-2.5 px-3 text-slate-400">
                    {a.target_languages.join(", ")}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Privacy & Configured retention target */}
      <div className="panel p-5 space-y-3">
        <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
          <Lock className="h-4 w-4 text-emerald-400" />
          Privacy and local limits
        </div>
        <p className="text-xs text-slate-300 leading-relaxed">
          {status.privacy_policy.summary}
        </p>
        <p className="text-sm text-orange-200">
          {status.offline_runner
            ? "Offline container requested. Host availability below does not confirm image readiness. Network audits are disabled."
            : "Native tools use your operating system permissions. Only scan trusted repositories in this mode."}
        </p>
        <p className="text-xs">
          Per tool · {status.limits.tool_memory_mb} MiB memory ·{" "}
          {status.limits.tool_cpu_seconds} CPU seconds ·{" "}
          {status.limits.tool_scratch_mb} MiB scratch budget
        </p>
        <div className="grid sm:grid-cols-3 gap-3 text-xs pt-2">
          <div className="rounded-lg bg-navy-900 border border-slate-800 p-3">
            <div className="text-slate-400">Max Archive / Extracted</div>
            <div className="font-mono text-slate-100 mt-1">
              {status.limits.max_archive_mb} MB /{" "}
              {status.limits.max_extracted_mb} MB
            </div>
          </div>
          <div className="rounded-lg bg-navy-900 border border-slate-800 p-3">
            <div className="text-slate-400">Max Files / File Size</div>
            <div className="font-mono text-slate-100 mt-1">
              {status.limits.max_files} files / {status.limits.max_file_kb} KB
            </div>
          </div>
          <div className="rounded-lg bg-navy-900 border border-slate-800 p-3">
            <div className="text-slate-400">
              Configured retention target / Snippet Window
            </div>
            <div className="font-mono text-slate-100 mt-1">
              {status.privacy_policy.retention_days} days /{" "}
              {status.privacy_policy.max_snippet_lines_stored} lines
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
