import React, { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  ArrowLeft,
  Sparkles,
  Loader2,
  ShieldAlert,
  FileCode2,
  Lock,
  CheckCircle2,
  AlertTriangle,
} from "lucide-react";
import { api } from "../lib/api";
import type { Finding } from "../types/api";
import { SeverityBadge } from "../components/Badges";

function FactorBar({ label, weight, value, reason }: { label: string; weight: string; value: number; reason?: string }) {
  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between text-xs">
        <span className="text-slate-300">
          {label} <span className="text-slate-500 font-mono">({weight})</span>
        </span>
        <span className="font-mono text-slate-100">{value.toFixed(2)}</span>
      </div>
      <div className="h-1.5 w-full rounded-full bg-slate-800 overflow-hidden">
        <div
          className="h-full rounded-full bg-blue-500"
          style={{ width: `${Math.max(4, Math.min(100, value * 100))}%` }}
        />
      </div>
      {reason && <p className="text-[11px] text-slate-500">{reason}</p>}
    </div>
  );
}

export function FindingDetailPage() {
  const { scanId, findingId } = useParams<{ scanId: string; findingId: string }>();
  const [finding, setFinding] = useState<Finding | null>(null);
  const [loading, setLoading] = useState(true);
  const [explaining, setExplaining] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!findingId) return;
    setLoading(true);
    setFinding(null);
    setError(null);
    let live = true;
    api
      .getFinding(findingId)
      .then(item => { if (live) setFinding(item); })
      .catch((err) => { if (live) setError(err instanceof Error ? err.message : "Failed to load finding."); })
      .finally(() => { if (live) setLoading(false); });
    return () => { live = false; };
  }, [findingId]);

  const handleExplain = async () => {
    if (!findingId) return;
    setExplaining(true);
    setError(null);
    try {
      const updated = await api.explainFinding(findingId);
      setFinding(updated);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to generate explanation.");
    } finally {
      setExplaining(false);
    }
  };

  if (loading) return <div className="panel p-8 text-sm text-slate-400">Loading finding details...</div>;
  if (!finding) {
    return (
      <div className="panel p-6 border-red-500/40 bg-red-500/10 text-sm text-red-300">
        {error || "Finding not found."}
      </div>
    );
  }

  const rf = finding.risk_factors;
  const ai = finding.ai_explanation;

  return (
    <div className="space-y-6 finding">
      <div className="flex items-center justify-between gap-4 flex-wrap">
        <Link
          to={`/scans/${scanId || finding.scan_id}`}
          className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-slate-100"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to Scan Results
        </Link>
        <button onClick={handleExplain} disabled={explaining} className="btn-primary text-xs py-2">
          {explaining ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Sparkles className="h-3.5 w-3.5" />}
          {ai ? "Refresh guidance" : "Explain finding"}
        </button>
      </div>

      <p className="text-xs text-slate-400">External AI selects review checks using rule metadata only. Scanner evidence stays local.</p>
      {/* Header Card */}
      <div className="panel p-6 space-y-3">
        <div className="flex items-center gap-2 flex-wrap">
          <SeverityBadge severity={finding.severity} />
          <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-300">
            {finding.analyzer}
          </span>
          {finding.cwe_id && (
            <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-blue-500/15 border border-blue-500/30 text-blue-300">
              {finding.cwe_id}
            </span>
          )}
          {finding.owasp_category && (
            <span className="text-[11px] px-2 py-0.5 rounded bg-slate-800 text-slate-300">
              {finding.owasp_category}
            </span>
          )}
          {finding.is_secret && (
            <span className="inline-flex items-center gap-1 text-[11px] px-2 py-0.5 rounded bg-red-500/15 border border-red-500/35 text-red-300">
              <Lock className="h-3 w-3" /> Secret Redacted · Blocked from LLM
            </span>
          )}
        </div>

        <h1 className="text-xl sm:text-2xl font-semibold text-slate-100">{finding.title}</h1>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs font-mono text-slate-400">
          <span className="inline-flex items-center gap-1.5 text-slate-200">
            <FileCode2 className="h-3.5 w-3.5 text-blue-400" />
            {finding.file_path}:{finding.start_line}
            {finding.end_line > finding.start_line ? `-${finding.end_line}` : ""}
          </span>
          <span>Rule: {finding.rule_id}</span>
          <span>Confidence: {finding.confidence}</span>
          <span>Source · static analysis</span>
        </div>
        <p className="text-sm text-slate-300 leading-relaxed pt-1">{finding.description}</p>
      </div>

      {error && (
        <div className="panel p-4 border-red-500/40 bg-red-500/10 text-xs text-red-300">{error}</div>
      )}

      <div className="grid lg:grid-cols-12 gap-6">
        {/* Left: Code & Evidence */}
        <div className="lg:col-span-7 space-y-6">
          <div className="panel p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-100">Scanner evidence</h2>
              <span className="text-[10px] uppercase tracking-wider px-2 py-0.5 rounded bg-slate-800 text-slate-400">
                Scanner Output
              </span>
            </div>
            <pre className="rounded-lg bg-navy-950 border border-slate-800 p-4 text-xs font-mono text-slate-200 overflow-x-auto whitespace-pre-wrap break-words">
              {finding.evidence || "No raw evidence string emitted."}
            </pre>
          </div>

          <div className="panel p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-100">Source context</h2>
              {finding.context_info?.origin && <span title={finding.context_info.origin.reason} className="text-sky-300">{finding.context_info.origin.kind.replace("_"," ")}</span>}
              {finding.context_info?.enclosing_function && (
                <span className="text-[11px] font-mono text-blue-300">
                  fn {finding.context_info.enclosing_function.name}()
                </span>
              )}
            </div>
            <pre className="rounded-lg bg-navy-950 border border-slate-800 p-4 text-xs font-mono text-slate-300 overflow-x-auto whitespace-pre">
              {finding.code_snippet || "No source snippet available."}
            </pre>
            {(finding.context_info?.related_call_sites?.length || 0) > 0 && (
              <div className="text-xs text-slate-400 pt-1">
                <span className="font-medium text-slate-300">Best-effort call sites:</span>{" "}
                <span className="font-mono">{finding.context_info.related_call_sites?.join(", ")}</span>
              </div>
            )}
          </div>

          <div className="panel p-5 space-y-2">
            <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <CheckCircle2 className="h-4 w-4 text-emerald-400" />
              Analyzer Remediation Guidance
            </h2>
            <p className="text-xs text-slate-300 whitespace-pre-line leading-relaxed">
              {finding.remediation}
            </p>
          </div>
        </div>

        {/* Right: Heuristic Risk Breakdown */}
        <div className="lg:col-span-5 space-y-6">
          <div className="panel p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                <ShieldAlert className="h-4 w-4 text-amber-400" />
                Heuristic Risk Breakdown
              </h2>
              <span className="text-[10px] uppercase tracking-wider px-2 py-0.5 rounded bg-amber-500/10 border border-amber-500/30 text-amber-300">
                Not ML
              </span>
            </div>
            <div className="flex items-baseline gap-2.5">
              <span className="text-3xl font-bold font-mono text-slate-100">
                {finding.risk_score.toFixed(2)}
              </span>
              <SeverityBadge severity={rf?.mapped_severity || finding.severity} />
            </div>
            <div className="text-[11px] font-mono text-slate-400">
              {rf?.formula || "0.4*S + 0.3*C + 0.2*E + 0.1*X"}
            </div>
            {rf && [rf.confidence_c, rf.severity_s, rf.exploitability_e, rf.exposure_x].every(Number.isFinite) && (
              <div className="space-y-3 pt-2 border-t border-slate-800">
                <FactorBar label="Severity (S)" weight="40%" value={rf.severity_s} />
                <FactorBar label="Confidence (C)" weight="30%" value={rf.confidence_c} />
                <FactorBar
                  label="Exploitability (E)"
                  weight="20%"
                  value={rf.exploitability_e}
                  reason={rf.exploitability_reason}
                />
                <FactorBar
                  label="Exposure (X)"
                  weight="10%"
                  value={rf.exposure_x}
                  reason={rf.exposure_reason}
                />
              </div>
            )}
          </div>

          <div className="panel p-5 space-y-2 text-xs text-slate-400">
            <div className="font-semibold text-slate-200">Attribution &amp; Grouping</div>
            <div>Primary Analyzer: <span className="font-mono text-slate-200">{finding.analyzer}</span></div>
            <div>Merged Analyzers: <span className="font-mono text-slate-200">{(finding.merged_analyzers || [finding.analyzer]).join(", ")}</span></div>
            <div>Duplicate Count Merged: <span className="font-mono text-slate-200">{finding.duplicate_count}</span></div>
            <div>Similarity Cluster ID: <span className="font-mono text-slate-200">{finding.cluster_id ?? "—"}</span></div>
            <div>Fingerprint: <span className="font-mono text-[11px] text-slate-400 break-all">{finding.fingerprint}</span></div>
          </div>
        </div>
      </div>

      {/* Clearly Separated AI Assessment Section */}
      <div className="panel p-6 border-indigo-500/35 bg-indigo-950/15 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-indigo-500/20 pb-3">
          <div className="flex items-center gap-2">
            <Sparkles className="h-4.5 w-4.5 text-indigo-400" />
            <h2 className="text-sm font-semibold text-slate-100">
              Review guidance
            </h2>
          </div>
          {ai && (
            <div className="flex items-center gap-2 flex-wrap">
              <span
                className={`text-[10px] font-semibold uppercase px-2 py-0.5 rounded border ${
                  ai.is_ai_generated
                    ? "bg-indigo-500/20 border-indigo-400/40 text-indigo-200"
                    : "bg-slate-800 border-slate-600 text-slate-300"
                }`}
              >
                {ai.is_ai_generated ? `AI-selected checks · ${ai.provider}` : `Deterministic Fallback · ${ai.provider}`}
              </span>
              <span className="text-[10px] font-medium uppercase px-2 py-0.5 rounded bg-slate-800 text-slate-300">
                Estimated false-positive risk · {ai.false_positive_risk}
              </span>
            </div>
          )}
        </div>

        {!ai ? (
          <div className="text-xs text-slate-400 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <span>No explanation has been generated yet for this finding.</span>
            <button onClick={handleExplain} disabled={explaining} className="btn-secondary text-xs">
              Generate Assessment
            </button>
          </div>
        ) : (
          <div className="space-y-4 text-xs leading-relaxed">
            {ai.warnings?.length > 0 && (
              <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-amber-200 flex items-start gap-2">
                <AlertTriangle className="h-3.5 w-3.5 shrink-0 mt-0.5" />
                <div>{ai.warnings.join(" ")}</div>
              </div>
            )}
            <div>
              <div className="text-[11px] uppercase tracking-wider text-indigo-300 font-semibold mb-1">Summary</div>
              <p className="text-slate-200">{ai.summary}</p>
            </div>
            <div className="grid md:grid-cols-2 gap-4">
              <div>
                <div className="text-[11px] uppercase tracking-wider text-indigo-300 font-semibold mb-1">
                  Technical Explanation
                </div>
                <p className="text-slate-300">{ai.technical_explanation}</p>
              </div>
              <div>
                <div className="text-[11px] uppercase tracking-wider text-indigo-300 font-semibold mb-1">
                  Potential Impact
                </div>
                <p className="text-slate-300">{ai.potential_impact}</p>
              </div>
              <div>
                <div className="text-[11px] uppercase tracking-wider text-indigo-300 font-semibold mb-1">
                  Evidence Assessment
                </div>
                <p className="text-slate-300">{ai.evidence_assessment}</p>
              </div>
              <div>
                <div className="text-[11px] uppercase tracking-wider text-indigo-300 font-semibold mb-1">
                  Remediation Recommendation
                </div>
                <p className="text-slate-300 whitespace-pre-line">{ai.remediation_recommendation}</p>
              </div>
            </div>
            {ai.suggested_code_fix && (
              <div>
                <div className="text-[11px] uppercase tracking-wider text-indigo-300 font-semibold mb-1">
                  Suggested Code Fix (Verify Before Applying)
                </div>
                <pre className="rounded-lg bg-navy-950 border border-slate-800 p-3 font-mono text-xs text-emerald-200 overflow-x-auto whitespace-pre-wrap">
                  {ai.suggested_code_fix}
                </pre>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
